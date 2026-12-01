<?php

namespace Tests\Feature;

use App\Contracts\SmartOltSnmpDriver;
use App\Models\SmartOltProfile;
use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\CData\CDataCliWriteService;
use App\Services\CData\CDataFaceplateService;
use App\Services\CData\CDataOltScanner;
use App\Services\Hioso\HiosoCliWriteService;
use App\Services\Hioso\HiosoFaceplateService;
use App\Services\SmartOltSnmpServiceResolver;
use App\Services\ZteCliProvisioningExecutor;
use App\Services\ZteProfileCatalogService;
use App\Support\SmartOltSupport;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Mockery;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Tests\TestCase;

class OltReliabilityPatchTest extends TestCase
{
    use RefreshDatabase;

    private function olt(array $attributes = []): SnmpOlt
    {
        $olt = new SnmpOlt;
        $olt->forceFill([
            'name' => 'OLT-RELIABILITY',
            'vendor' => 'ZTE C320',
            'ip' => '192.0.2.89',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_username' => 'admin',
            'cli_password' => 'test-only-secret',
            ...$attributes,
        ])->save();

        return $olt->refresh();
    }

    private function profile(SnmpOlt $olt): SmartOltProfile
    {
        return SmartOltProfile::create([
            'snmp_olt_id' => $olt->id,
            'profile_type' => 'tcont',
            'name' => 'OLD',
            'params' => ['type' => 4, 'maximum' => 102400],
            'source' => 'original',
            'is_active' => true,
        ]);
    }

    public static function profileActions(): array
    {
        return [['store'], ['update'], ['destroy'], ['sync']];
    }

    #[DataProvider('profileActions')]
    public function test_failed_profile_cli_keeps_catalog_and_dirty_state_unchanged(string $action): void
    {
        $olt = $this->olt();
        $profile = $this->profile($olt)->refresh();
        $before = $profile->getAttributes();
        $executor = Mockery::mock(ZteCliProvisioningExecutor::class);
        // Valid-looking partial output must not be imported after an execution failure.
        $executor->shouldReceive('execute')->once()->andReturn([
            'ok' => false,
            'error' => 'CLI read timed out',
            'output' => "Profile name : PARTIAL\n 4 0 0 204800\nOLT#",
        ]);
        $this->app->instance(ZteCliProvisioningExecutor::class, $executor);
        $this->actingAs(User::factory()->admin()->create());
        $payload = [
            'profile_type' => 'tcont', 'name' => 'NEW',
            'params' => ['type' => 4, 'maximum' => 204800],
            'is_active' => true, 'execute_cli' => true,
        ];
        $response = match ($action) {
            'store' => $this->post(route('smartolt.profiles.store', $olt), $payload),
            'update' => $this->put(route('smartolt.profiles.update', [$olt, $profile]), $payload),
            'destroy' => $this->delete(route('smartolt.profiles.destroy', [$olt, $profile]), ['execute_cli' => true]),
            'sync' => $this->post(route('smartolt.profiles.sync', $olt)),
        };

        $response->assertRedirect(route('smartolt.profiles.index', $olt))
            ->assertSessionHas('error')
            ->assertSessionMissing('success');
        $this->assertSame($before, $profile->fresh()->getAttributes());
        $this->assertSame(['OLD'], SmartOltProfile::where('snmp_olt_id', $olt->id)->pluck('name')->all());
        $this->assertNull($olt->fresh()->config_changed_at);
        $this->assertNull($olt->fresh()->config_dirty_since);
    }

    public function test_catalog_service_rejects_failed_execution_before_parsing_or_writing(): void
    {
        $olt = $this->olt();
        $executor = Mockery::mock(ZteCliProvisioningExecutor::class);
        $executor->shouldReceive('execute')->once()->andReturn(['ok' => false, 'error' => null, 'output' => '']);
        $catalog = Mockery::mock(ZteProfileCatalogService::class, [$executor])->makePartial();
        $catalog->shouldNotReceive('parse');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(__('olt.cli_exec_failed'));
        $catalog->syncFromOlt($olt);
    }

    public function test_successful_profile_cli_still_updates_catalog_and_marks_change(): void
    {
        $olt = $this->olt();
        $executor = Mockery::mock(ZteCliProvisioningExecutor::class);
        $executor->shouldReceive('execute')->once()->andReturn(['ok' => true, 'error' => null, 'output' => 'OLT#']);
        $this->app->instance(ZteCliProvisioningExecutor::class, $executor);

        $this->actingAs(User::factory()->admin()->create())
            ->post(route('smartolt.profiles.store', $olt), [
                'profile_type' => 'tcont', 'name' => 'NEW',
                'params' => ['type' => 4, 'maximum' => 102400],
                'is_active' => true, 'execute_cli' => true,
            ])->assertSessionHas('success')->assertSessionMissing('error');

        $this->assertTrue(SmartOltProfile::where('snmp_olt_id', $olt->id)->where('name', 'NEW')->exists());
        $this->assertTrue($olt->fresh()->hasUnsavedConfig());
    }

    private function scanner(bool $fails = false): CDataOltScanner
    {
        $driver = Mockery::mock(SmartOltSnmpDriver::class);
        $driver->shouldReceive('getSystemInfo')->once()->andReturn(['sys_name' => 'NEW-SYSTEM']);
        $driver->shouldReceive('getPorts')->once()->andReturn([['slot' => 1, 'port' => 1, 'oper_status' => 'unknown']]);
        $onus = $driver->shouldReceive('getRegisteredOnus')->once();
        if ($fails) {
            $onus->andThrow(new RuntimeException('inventory failed'));
        } else {
            $onus->andReturn([['slot' => 1, 'port' => 1, 'onu_id' => 7, 'online' => true]]);
        }
        $resolver = Mockery::mock(SmartOltSnmpServiceResolver::class);
        $resolver->shouldReceive('resolve')->once()->andReturn($driver);
        $resolver->shouldReceive('driverKey')->once()->andReturn(SmartOltSupport::DRIVER_HIOSO_EPON);
        $cdataPanel = Mockery::mock(CDataFaceplateService::class);
        $cdataPanel->shouldNotReceive('collect');
        $hiosoPanel = Mockery::mock(HiosoFaceplateService::class);
        if (! $fails) {
            // Faceplate failure is still best-effort and must retain its previous cache.
            $hiosoPanel->shouldReceive('build')->once()->andThrow(new RuntimeException('panel unavailable'));
        }

        return new CDataOltScanner($resolver, $cdataPanel, $hiosoPanel);
    }

    private function staleSnapshot(): array
    {
        return [
            'ok' => false, 'error' => 'old failure', 'driver' => 'old-driver',
            'system' => ['sys_name' => 'OLD-SYSTEM'],
            'panel' => ['cached' => true],
            'port_onus' => ['old' => ['onus' => [['onu_id' => 99]]]],
        ];
    }

    public function test_successful_scan_persists_health_and_inventory_in_one_final_update(): void
    {
        $this->freezeTime();
        $olt = $this->olt(['last_test_result' => $this->staleSnapshot()]);
        $updates = [];
        DB::listen(function ($event) use (&$updates) {
            if (str_starts_with(strtolower($event->sql), 'update "snmp_olts"')) {
                $updates[] = $event->sql;
            }
        });

        $this->assertSame(1, $this->scanner()->scan($olt));
        $this->assertCount(1, $updates);
        $snapshot = $olt->fresh()->last_test_result;
        $this->assertTrue($snapshot['ok']);
        $this->assertNull($snapshot['error']);
        $this->assertSame(SmartOltSupport::DRIVER_HIOSO_EPON, $snapshot['driver']);
        $this->assertSame('NEW-SYSTEM', $snapshot['system']['sys_name']);
        $this->assertSame(['cached' => true], $snapshot['panel']);
        $this->assertSame('up', $snapshot['ports'][0]['oper_status']);
        $this->assertSame(7, $snapshot['port_onus']['1_1']['onus'][0]['onu_id']);
        $this->assertArrayNotHasKey('old', $snapshot['port_onus']);
        $this->assertSame(now()->format('Y-m-d H:i:s'), $olt->fresh()->last_polled_at->format('Y-m-d H:i:s'));
    }

    public function test_failed_scan_leaves_cached_snapshot_and_poll_timestamp_intact(): void
    {
        $olt = $this->olt([
            'last_test_result' => $this->staleSnapshot(),
            'last_polled_at' => now()->subHour(),
        ]);
        $before = $olt->getAttributes();
        try {
            $this->scanner(true)->scan($olt);
            $this->fail('Scan must propagate inventory failure.');
        } catch (RuntimeException $exception) {
            $this->assertSame('inventory failed', $exception->getMessage());
        }
        $this->assertSame($before, $olt->fresh()->getAttributes());
        $this->assertSame($this->staleSnapshot(), $olt->last_test_result);
    }

    public static function saveFamilies(): array
    {
        return [
            ['ZTE C320', ZteCliProvisioningExecutor::class, 'smartolt.config.save'],
            ['C-Data EPON 17409', CDataCliWriteService::class, 'cdata-olt.config.save'],
            ['HiOSO EPON 25355', HiosoCliWriteService::class, 'hioso-olt.config.save'],
        ];
    }

    #[DataProvider('saveFamilies')]
    public function test_incomplete_write_never_marks_config_saved(string $vendor, string $service, string $route): void
    {
        $olt = $this->olt([
            'vendor' => $vendor,
            'config_changed_at' => now()->subMinutes(15),
            'config_dirty_since' => now()->subMinutes(15),
        ]);
        $writer = Mockery::mock($service);
        $save = $writer->shouldReceive('saveConfig')->once();
        if ($service === ZteCliProvisioningExecutor::class) {
            $save->andReturn(['ok' => false, 'output' => '', 'error' => 'CLI read timed out']);
        } else {
            $save->andThrow(new RuntimeException('CLI connection closed before expected prompt'));
        }
        $this->app->instance($service, $writer);

        $this->actingAs(User::factory()->admin()->create())->post(route($route, $olt))
            ->assertSessionHas('error')->assertSessionMissing('success');
        $olt->refresh();
        $this->assertTrue($olt->hasUnsavedConfig());
        $this->assertNull($olt->config_saved_at);
    }
}
