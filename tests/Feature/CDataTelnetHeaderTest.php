<?php

namespace Tests\Feature;

use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\CData\CDataGponPortService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class CDataTelnetHeaderTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        $this->app->instance(CDataGponPortService::class, new class extends CDataGponPortService
        {
            public function vlans(SnmpOlt $olt): array
            {
                return [];
            }
        });
    }

    /** @param array<string, mixed> $overrides */
    private function makeCDataOlt(array $overrides = [], ?int $ownerId = null): SnmpOlt
    {
        $olt = SnmpOlt::create(array_merge([
            'name' => 'CDATA-HDR',
            'vendor' => 'C-Data GPON 34592',
            'ip' => '10.60.0.1',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_port' => 23,
            'cli_username' => 'admin',
            'cli_password' => 'secret',
            'last_test_result' => [
                'onu_scanned_at' => now()->toIso8601String(),
                'cdata' => ['firmware_v3' => true],
            ],
        ], $overrides));

        if ($ownerId !== null) {
            $olt->forceFill(['owner_user_id' => $ownerId])->save();
        }

        return $olt;
    }

    public function test_cdata_detail_and_vlans_serialize_can_telnet_and_telnet_ready(): void
    {
        $admin = User::factory()->admin()->create();
        $partner = User::factory()->partner()->create();
        $global = $this->makeCDataOlt();
        $partner->partnerOlts()->sync([$global->id]);

        // Admin on ready telnet OLT: both true, password never leaked.
        foreach ([route('cdata-olt.detail', $global), route('cdata-olt.vlans', $global)] as $url) {
            $this->actingAs($admin)->get($url)->assertOk()->assertInertia(fn (Assert $page) => $page
                ->where('olt.can_telnet', true)
                ->where('olt.telnet_ready', true)
                ->missing('olt.cli_password'));
        }

        // Partner assigned to global OLT: can_telnet must be false.
        foreach ([route('cdata-olt.detail', $global), route('cdata-olt.vlans', $global)] as $url) {
            $this->actingAs($partner)->get($url)->assertOk()->assertInertia(fn (Assert $page) => $page
                ->where('olt.can_telnet', false)
                ->where('olt.telnet_ready', true));
        }
    }

    public function test_cdata_telnet_ready_is_false_when_credentials_missing_or_transport_not_telnet_or_ip_blocked(): void
    {
        $admin = User::factory()->admin()->create();
        $noPass = $this->makeCDataOlt(['ip' => '10.60.0.2', 'cli_password' => null]);
        $ssh = $this->makeCDataOlt(['ip' => '10.60.0.3', 'cli_transport' => 'ssh']);
        $loopback = $this->makeCDataOlt(['ip' => '127.0.0.1']);

        foreach ([$noPass, $ssh, $loopback] as $olt) {
            $this->actingAs($admin)
                ->get(route('cdata-olt.detail', $olt))
                ->assertOk()
                ->assertInertia(fn (Assert $page) => $page
                    ->where('olt.can_telnet', true)
                    ->where('olt.telnet_ready', false));
        }
    }
}
