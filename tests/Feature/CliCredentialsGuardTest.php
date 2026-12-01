<?php

namespace Tests\Feature;

use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\CData\CDataCliWriteService;
use App\Services\CData\CDataOltScanner;
use App\Services\Hioso\HiosoCliWriteService;
use App\Services\ZteCliProvisioningExecutor;
use App\Support\CliCredentials;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Mockery;
use RuntimeException;
use Tests\TestCase;

class CliCredentialsGuardTest extends TestCase
{
    use RefreshDatabase;

    public function test_helper_rejects_control_characters_and_allows_printable_spaces_and_punctuation(): void
    {
        foreach (["admin\r\nshow", "admin\n", "admin\t", "admin\0", "admin\x1B", "admin\x7F"] as $bad) {
            $this->assertFalse(CliCredentials::isSafeValue($bad));

            $badUserOlt = new SnmpOlt(['ip' => '10.10.0.1', 'cli_username' => $bad, 'cli_password' => 'valid']);
            $this->assertFalse(CliCredentials::isSafe($badUserOlt));

            $badPassOlt = new SnmpOlt(['ip' => '10.10.0.1', 'cli_username' => 'admin', 'cli_password' => $bad]);
            $this->assertFalse(CliCredentials::isSafe($badPassOlt));

            try {
                CliCredentials::assertSafe($badPassOlt);
                $this->fail('Expected RuntimeException for control char credential.');
            } catch (RuntimeException $e) {
                $this->assertSame(__('olt.cli_credentials_invalid'), $e->getMessage());
                $this->assertStringNotContainsString($bad, $e->getMessage());
            }
        }

        foreach ([null, '', 'admin ops', 'P@ss w0rd!#%&*()_+-=[]{}|;:",./<>?'] as $good) {
            $this->assertTrue(CliCredentials::isSafeValue($good));
            $olt = new SnmpOlt(['ip' => '10.10.0.1', 'cli_username' => 'ops user', 'cli_password' => $good]);
            CliCredentials::assertSafe($olt);
        }
    }

    public function test_all_four_olt_inventory_controllers_reject_control_chars_and_allow_spaces_punctuation(): void
    {
        $admin = User::factory()->admin()->create();
        $scanner = Mockery::mock(CDataOltScanner::class);
        $scanner->shouldReceive('scan')->andReturn(['ok' => true, 'summary' => ['total_onus' => 0]]);
        $this->app->instance(CDataOltScanner::class, $scanner);

        $routes = [
            ['smartolt.store', 'smartolt.update', 'ZTE C320', []],
            ['cdata-olt.store', 'cdata-olt.update', 'C-Data', []],
            ['hioso-olt.store', 'hioso-olt.update', 'HiOSO', []],
            ['hsgq-olt.store', 'hsgq-olt.update', 'HSGQ', []],
        ];

        $counter = 10;
        foreach ($routes as [$storeRoute, $updateRoute, $vendor, $extra]) {
            $base = [
                'name' => "OLT-CRED-{$counter}",
                'vendor' => $vendor,
                'ip' => "10.90.0.{$counter}",
                'snmp_port' => 161,
                'snmp_read_community' => 'public',
                'snmp_version' => 'v2c',
                'cli_transport' => 'telnet',
                'cli_port' => 23,
                ...$extra,
            ];

            $this->actingAs($admin)
                ->post(route($storeRoute), [...$base, 'cli_username' => "bad\r\nuser", 'cli_password' => 'ok'])
                ->assertSessionHasErrors('cli_username');

            $this->actingAs($admin)
                ->post(route($storeRoute), [...$base, 'cli_username' => 'good', 'cli_password' => "bad\x1Bpass"])
                ->assertSessionHasErrors('cli_password');

            $this->actingAs($admin)
                ->post(route($storeRoute), [...$base, 'cli_username' => 'ops user', 'cli_password' => 'p@ss word!#'])
                ->assertSessionHasNoErrors();

            $olt = SnmpOlt::where('ip', $base['ip'])->firstOrFail();

            $this->actingAs($admin)
                ->put(route($updateRoute, $olt), [...$base, 'cli_username' => "bad\tuser"])
                ->assertSessionHasErrors('cli_username');

            $this->actingAs($admin)
                ->put(route($updateRoute, $olt), [...$base, 'cli_username' => 'ops user', 'cli_password' => "bad\x7Fpass"])
                ->assertSessionHasErrors('cli_password');

            $this->actingAs($admin)
                ->put(route($updateRoute, $olt), [...$base, 'cli_username' => 'ops user 2', 'cli_password' => 'p@ss word!#2'])
                ->assertSessionHasNoErrors();

            // Leading/trailing control characters must NOT be silently trimmed away.
            $this->actingAs($admin)
                ->post(route($storeRoute), [...$base, 'ip' => '10.90.1.'.($counter + 50), 'cli_username' => "\nadmin", 'cli_password' => 'ok'])
                ->assertSessionHasErrors('cli_username');

            $this->actingAs($admin)
                ->put(route($updateRoute, $olt), [...$base, 'cli_username' => 'ops user 2', 'cli_password' => "secret\r\n"])
                ->assertSessionHasErrors('cli_password');

            $counter++;
        }
    }

    public function test_existing_record_cli_writers_reject_control_characters_before_opening_socket(): void
    {
        $olt = new SnmpOlt([
            'name' => 'OLT-LEGACY',
            'vendor' => 'ZTE C300',
            'ip' => '10.91.0.2',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_port' => 23,
            'cli_username' => "admin\r\nenable",
            'cli_password' => 'secret',
        ]);

        // ZTE executor execute() & saveConfig()
        try {
            app(ZteCliProvisioningExecutor::class)->execute($olt, 'show version');
            $this->fail('Expected ZTE execute to reject control chars.');
        } catch (RuntimeException $e) {
            $this->assertSame(__('olt.cli_credentials_invalid'), $e->getMessage());
        }

        try {
            app(ZteCliProvisioningExecutor::class)->saveConfig($olt);
            $this->fail('Expected ZTE saveConfig to reject control chars.');
        } catch (RuntimeException $e) {
            $this->assertSame(__('olt.cli_credentials_invalid'), $e->getMessage());
        }

        // C-Data InteractsWithCDataCli::openCliSession() via saveConfig()
        $cdata = new SnmpOlt([
            'name' => 'CDATA-LEGACY',
            'vendor' => 'C-Data',
            'ip' => '10.91.0.3',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_port' => 23,
            'cli_username' => 'admin',
            'cli_password' => "pass\0word",
        ]);
        try {
            app(CDataCliWriteService::class)->saveConfig($cdata);
            $this->fail('Expected C-Data saveConfig to reject control chars.');
        } catch (RuntimeException $e) {
            $this->assertSame(__('olt.cli_credentials_invalid'), $e->getMessage());
        }

        // HiOSO HiosoCliWriteService::openSession() via saveConfig()
        try {
            app(HiosoCliWriteService::class)->saveConfig($cdata);
            $this->fail('Expected HiOSO saveConfig to reject control chars.');
        } catch (RuntimeException $e) {
            $this->assertSame(__('olt.cli_credentials_invalid'), $e->getMessage());
        }
    }
}
