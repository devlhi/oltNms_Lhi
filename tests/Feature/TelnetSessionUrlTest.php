<?php

namespace Tests\Feature;

use App\Models\AuditLog;
use App\Models\SnmpOlt;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class TelnetSessionUrlTest extends TestCase
{
    use RefreshDatabase;

    private function olt(array $overrides = []): SnmpOlt
    {
        return SnmpOlt::create(array_merge([
            'name' => 'OLT-C320-PATI',
            'vendor' => 'ZTE C320',
            'ip' => '10.30.0.9',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_username' => 'admin',
            'cli_password' => 'secret',
        ], $overrides));
    }

    private function admin(): User
    {
        return User::factory()->create(['role' => 'admin']);
    }

    public function test_ws_url_keeps_non_standard_port(): void
    {
        // Deploy Docker mem-publish container :80 ke host :8080. Kalau port hilang,
        // browser menembak ws://localhost:80 -> "WebSocket error" walau daemon hidup.
        config(['telnet.ws_url' => '/telnet-ws']);

        $response = $this->actingAs($this->admin())
            ->post('http://localhost:8080/smartolt/'.$this->olt()->id.'/telnet/token');

        $response->assertOk();
        $this->assertStringStartsWith('ws://localhost:8080/telnet-ws?token=', $response->json('ws_url'));
    }

    public function test_ws_url_uses_wss_without_port_on_https(): void
    {
        config(['telnet.ws_url' => '/telnet-ws']);

        $response = $this->actingAs($this->admin())
            ->post('https://nms.kusumavision.net/smartolt/'.$this->olt()->id.'/telnet/token');

        $response->assertOk();
        $this->assertStringStartsWith('wss://nms.kusumavision.net/telnet-ws?token=', $response->json('ws_url'));
    }

    public function test_direct_fallback_uses_ws_for_local_ipv4_host(): void
    {
        config(['telnet.ws_url' => null, 'telnet.proxy.port' => 6002]);

        $response = $this->actingAs($this->admin())
            ->post('http://127.0.0.1:8000/smartolt/'.$this->olt()->id.'/telnet/token');

        $response->assertOk();
        $this->assertStringStartsWith('ws://127.0.0.1:6002?token=', $response->json('ws_url'));
    }

    public function test_direct_fallback_brackets_ipv6_host(): void
    {
        config(['telnet.ws_url' => null, 'telnet.proxy.port' => 6002]);

        $response = $this->actingAs($this->admin())
            ->post('http://[::1]:8000/smartolt/'.$this->olt()->id.'/telnet/token');

        $response->assertOk();
        $this->assertStringStartsWith('ws://[::1]:6002?token=', $response->json('ws_url'));
    }

    public function test_direct_fallback_uses_wss_on_https_for_ipv4_and_ipv6(): void
    {
        config(['telnet.ws_url' => null, 'telnet.proxy.port' => 6002]);
        $user = $this->admin();
        $olt = $this->olt();

        $ipv4 = $this->actingAs($user)
            ->post('https://127.0.0.1:8443/smartolt/'.$olt->id.'/telnet/token');
        $ipv4->assertOk();
        $this->assertStringStartsWith('wss://127.0.0.1:6002?token=', $ipv4->json('ws_url'));

        $ipv6 = $this->actingAs($user)
            ->post('https://[::1]/smartolt/'.$olt->id.'/telnet/token');
        $ipv6->assertOk();
        $this->assertStringStartsWith('wss://[::1]:6002?token=', $ipv6->json('ws_url'));
    }

    public function test_blocked_target_issues_no_token(): void
    {
        config(['telnet.ws_url' => null]);
        $olt = $this->olt(['ip' => '127.0.0.1']);

        $response = $this->actingAs($this->admin())
            ->post('http://127.0.0.1:8000/smartolt/'.$olt->id.'/telnet/token');

        $response->assertStatus(422);
        $this->assertNull($response->json('token'));
        $this->assertNull($response->json('ws_url'));
        $this->assertSame(0, AuditLog::where('event', AuditLog::EVENT_TELNET_OPENED)->count());
    }

    public function test_missing_or_invalid_credentials_issue_no_token(): void
    {
        config(['telnet.ws_url' => null]);
        $user = $this->admin();

        $missing = $this->olt(['cli_password' => '']);
        $missingResponse = $this->actingAs($user)
            ->post('http://127.0.0.1:8000/smartolt/'.$missing->id.'/telnet/token');

        $missingResponse->assertStatus(422);
        $this->assertNull($missingResponse->json('token'));
        $this->assertNull($missingResponse->json('ws_url'));

        $injected = $this->olt([
            'ip' => '10.30.0.10',
            'cli_username' => "admin\r\nreboot",
            'cli_password' => "pass\nword",
        ]);
        $injectedResponse = $this->actingAs($user)
            ->post('http://127.0.0.1:8000/smartolt/'.$injected->id.'/telnet/token');

        $injectedResponse->assertStatus(422);
        $this->assertNull($injectedResponse->json('token'));
        $this->assertNull($injectedResponse->json('ws_url'));
        $this->assertStringNotContainsString('reboot', (string) $injectedResponse->json('message'));
        $this->assertStringNotContainsString("pass\nword", (string) $injectedResponse->json('message'));
        $this->assertSame(0, AuditLog::where('event', AuditLog::EVENT_TELNET_OPENED)->count());
    }
}
