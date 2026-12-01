<?php

namespace Tests\Feature\Api;

use App\Models\AuditLog;
use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\CData\CDataCliWriteService;
use App\Services\Hioso\HiosoCliWriteService;
use App\Services\Hsgq\HsgqWebService;
use App\Services\ZteCliProvisioningExecutor;
use App\Services\ZteRemoteOnuService;
use App\Support\ApiAbilities;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Mockery;
use Tests\TestCase;

/**
 * Uji REST API v1 kontrol OLT/ONU: filter IP OLT, hardening rename,
 * toggle state ONU, dan save config eksplisit menggunakan Bearer token Sanctum.
 */
class ApiOltControlTest extends TestCase
{
    use RefreshDatabase;

    private function bearer(User $user, array $abilities = [ApiAbilities::WILDCARD]): array
    {
        $token = $user->createToken('api-test', $abilities)->plainTextToken;
        // Sanctum caches the resolved user per app instance; reset so each token is authenticated independently.
        $this->app['auth']->forgetGuards();

        return ['Authorization' => 'Bearer '.$token];
    }

    private function seedZteOlt(array $overrides = []): SnmpOlt
    {
        return SnmpOlt::create(array_merge([
            'name' => 'OLT-ZTE-C320',
            'vendor' => 'ZTE C320',
            'ip' => '10.40.0.10',
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_username' => 'zte',
            'cli_password' => 'SuperSecretOltPass',
            'last_test_result' => [
                'ok' => true,
                'system' => ['sys_descr' => 'ZTE ZXA10 C320'],
                'ports' => [
                    ['slot' => 1, 'port' => 1, 'if_index' => 268501248, 'name' => 'gpon-olt_1/1/1', 'oper_status' => 'up'],
                ],
                'port_onus' => [
                    '1_1' => [
                        'slot' => 1,
                        'port' => 1,
                        'count' => 1,
                        'onus' => [
                            [
                                'onu_id' => 5,
                                'slot' => 1,
                                'port' => 1,
                                'if_index' => 268501248,
                                'serial_number' => 'ZTEGC1234567',
                                'name' => 'Pelanggan Lama',
                                'description' => 'Desc Lama',
                                'admin_state' => 'active',
                                'admin_state_code' => 1,
                            ],
                        ],
                    ],
                ],
            ],
        ], $overrides));
    }

    private function seedCDataGponOlt(array $overrides = []): SnmpOlt
    {
        return SnmpOlt::create(array_merge([
            'name' => 'OLT-CDATA-GPON',
            'vendor' => 'C-Data GPON 34592',
            'ip' => '10.40.0.20',
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_username' => 'admin',
            'cli_password' => 'CdataSecret99',
            'last_test_result' => [
                'ok' => true,
                'system' => ['sys_descr' => 'FD1604E-C1'],
                'panel' => ['device' => ['sw_version' => 'V3.4.28_251209']],
                'port_onus' => [
                    '1_1' => [
                        'slot' => 1,
                        'port' => 1,
                        'count' => 1,
                        'onus' => [
                            [
                                'onu_id' => 1,
                                'slot' => 1,
                                'port' => 1,
                                'serial_number' => 'HWTC00000001',
                                'name' => 'ONT-CData-1',
                                'admin_state' => 'enable',
                            ],
                        ],
                    ],
                ],
            ],
        ], $overrides));
    }

    public function test_olts_index_filters_exact_ip(): void
    {
        $a = $this->seedZteOlt(['name' => 'OLT-A', 'ip' => '10.40.0.10']);
        $this->seedCDataGponOlt(['name' => 'OLT-B', 'ip' => '10.40.0.20']);
        $operator = User::factory()->create();

        $this->withHeaders($this->bearer($operator))
            ->getJson('/api/v1/olts?ip=10.40.0.10')
            ->assertOk()
            ->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.id', $a->id)
            ->assertJsonPath('data.0.ip', '10.40.0.10');

        $this->withHeaders($this->bearer($operator))
            ->getJson('/api/v1/olts?ip=10.40.0.99')
            ->assertOk()
            ->assertJsonCount(0, 'data');
    }

    public function test_rename_rejects_control_characters_without_silently_stripping(): void
    {
        $olt = $this->seedZteOlt();
        $operator = User::factory()->create();

        $mock = Mockery::mock(ZteRemoteOnuService::class);
        $mock->shouldNotReceive('setInfo');
        $this->app->instance(ZteRemoteOnuService::class, $mock);

        foreach (["Bad\nName", "Bad\rName", "Trailing\n", "Null\x00Byte"] as $bad) {
            $this->withHeaders($this->bearer($operator))
                ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/5/name", ['name' => $bad])
                ->assertStatus(422)
                ->assertJsonValidationErrors('name');
        }
    }

    public function test_rename_cdata_enforces_max_128_and_rejects_quotes(): void
    {
        $olt = $this->seedCDataGponOlt();
        $operator = User::factory()->create();

        $mock = Mockery::mock(CDataCliWriteService::class);
        $mock->shouldNotReceive('setDescription');
        $this->app->instance(CDataCliWriteService::class, $mock);

        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/1/name", ['name' => str_repeat('A', 129)])
            ->assertStatus(422)
            ->assertJsonValidationErrors('name');

        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/1/name", ['name' => 'Bad "Quote'])
            ->assertStatus(422)
            ->assertJsonValidationErrors('name');
    }

    public function test_rename_server_resolves_if_index_and_rejects_mismatched_client_index(): void
    {
        $olt = $this->seedZteOlt();
        $operator = User::factory()->create();

        $mock = Mockery::mock(ZteRemoteOnuService::class);
        $mock->shouldReceive('setInfo')->once()
            ->withArgs(fn (SnmpOlt $o, int $ifIndex, int $onuId, ?string $name) => $ifIndex === 268501248 && $onuId === 5 && $name === 'Valid Name');
        $this->app->instance(ZteRemoteOnuService::class, $mock);

        // Mismatched client if_index must be rejected before setInfo.
        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/5/name", ['name' => 'Tampered', 'if_index' => 999999])
            ->assertStatus(422)
            ->assertJsonValidationErrors('if_index');

        // Matching client if_index succeeds and labels verification_source as cache_only.
        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/5/name", ['name' => 'Valid Name', 'if_index' => 268501248])
            ->assertOk()
            ->assertJsonPath('data.ok', true)
            ->assertJsonPath('data.verified', false)
            ->assertJsonPath('data.verification_source', 'cache_only')
            ->assertJsonPath('data.cache_updated', true);

        $this->assertDatabaseHas('audit_logs', [
            'event' => 'api.onu.renamed',
            'auditable_id' => $olt->id,
        ]);
    }

    public function test_state_zte_toggles_active_updates_cache_and_audits(): void
    {
        $olt = $this->seedZteOlt();
        $operator = User::factory()->create();

        $mock = Mockery::mock(ZteRemoteOnuService::class);
        $mock->shouldReceive('setActiveState')->once()
            ->withArgs(fn (SnmpOlt $o, int $ifIndex, int $onuId, bool $active) => $o->id === $olt->id && $ifIndex === 268501248 && $onuId === 5 && $active === false)
            ->andReturn(true);
        $this->app->instance(ZteRemoteOnuService::class, $mock);

        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/5/state", [
                'active' => false,
                'expected_serial' => 'ZTEGC1234567',
            ])
            ->assertOk()
            ->assertJsonPath('data.ok', true)
            ->assertJsonPath('data.active', false)
            ->assertJsonPath('data.admin_state', 'disabled')
            ->assertJsonPath('data.verified', false)
            ->assertJsonPath('data.verification_source', 'cache_only');

        $olt->refresh();
        $this->assertSame('disabled', $olt->last_test_result['port_onus']['1_1']['onus'][0]['admin_state']);
        $this->assertSame(2, $olt->last_test_result['port_onus']['1_1']['onus'][0]['admin_state_code']);
        $this->assertDatabaseHas('audit_logs', ['event' => 'api.onu.state_changed', 'auditable_id' => $olt->id]);
    }

    public function test_state_rejects_serial_mismatch_and_mismatched_if_index(): void
    {
        $olt = $this->seedZteOlt();
        $operator = User::factory()->create();

        $mock = Mockery::mock(ZteRemoteOnuService::class);
        $mock->shouldNotReceive('setActiveState');
        $this->app->instance(ZteRemoteOnuService::class, $mock);

        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/5/state", [
                'active' => false,
                'expected_serial' => 'WRONG1234567',
            ])
            ->assertStatus(422)
            ->assertJsonValidationErrors('expected_serial');

        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/5/state", [
                'active' => false,
                'if_index' => 11111,
            ])
            ->assertStatus(422)
            ->assertJsonValidationErrors('if_index');
    }

    public function test_state_cdata_and_hioso_branch_correctly_and_keep_cache_unchanged_on_failure(): void
    {
        $cdataOlt = $this->seedCDataGponOlt();
        $hiosoOlt = SnmpOlt::create([
            'name' => 'OLT-HIOSO',
            'vendor' => 'HiOSO HA7304',
            'ip' => '10.40.0.30',
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'last_test_result' => [
                'ok' => true,
                'system' => ['sys_descr' => 'HiOSO EPON'],
                'port_onus' => ['0_1' => ['slot' => 0, 'port' => 1, 'onus' => [['onu_id' => 2, 'admin_state' => 'enable']]]],
            ],
        ]);
        $operator = User::factory()->create();

        $cdataMock = Mockery::mock(CDataCliWriteService::class);
        $cdataMock->shouldReceive('setState')->once()
            ->withArgs(fn (SnmpOlt $o, string $iface, int $slot, int $port, int $onuId, bool $active) => $iface === 'gpon' && $slot === 1 && $port === 1 && $onuId === 1 && $active === false)
            ->andReturn(['ok' => true, 'output' => '', 'error' => null]);
        $this->app->instance(CDataCliWriteService::class, $cdataMock);

        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$cdataOlt->id}/onus/1/1/1/state", ['active' => false])
            ->assertOk()
            ->assertJsonPath('data.admin_state', 'disable');

        $hiosoMock = Mockery::mock(HiosoCliWriteService::class);
        $hiosoMock->shouldReceive('setState')->once()
            ->withArgs(fn (SnmpOlt $o, int $port, int $onuId, bool $active) => $port === 1 && $onuId === 2 && $active === false)
            ->andReturn(['ok' => false, 'output' => '% invalid', 'error' => 'command rejected']);
        $this->app->instance(HiosoCliWriteService::class, $hiosoMock);

        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$hiosoOlt->id}/onus/0/1/2/state", ['active' => false])
            ->assertStatus(422)
            ->assertJsonPath('data.ok', false)
            ->assertJsonPath('data.cache_updated', false);

        $hiosoOlt->refresh();
        $this->assertSame('enable', $hiosoOlt->last_test_result['port_onus']['0_1']['onus'][0]['admin_state']);
    }

    public function test_state_rejects_c600_and_demo_and_missing_ability(): void
    {
        $c600 = $this->seedZteOlt([
            'name' => 'OLT-C600',
            'vendor' => 'ZTE C600',
            'ip' => '10.40.0.40',
            'last_test_result' => ['ok' => true, 'system' => ['sys_descr' => 'ZXA10 C600']],
        ]);
        $operator = User::factory()->create();

        $this->withHeaders($this->bearer($operator))
            ->postJson("/api/v1/olts/{$c600->id}/onus/1/1/5/state", ['active' => true])
            ->assertStatus(422);

        $demoOlt = $this->seedZteOlt(['is_demo' => true, 'ip' => '10.40.0.41']);
        $demo = User::factory()->demo()->create();
        $this->withHeaders($this->bearer($demo))
            ->postJson("/api/v1/olts/{$demoOlt->id}/onus/1/1/5/state", ['active' => true])
            ->assertStatus(403);

        $readOnlyHeaders = $this->bearer($operator, ApiAbilities::forToken([ApiAbilities::OLT_READ], allOlts: true));
        $this->withHeaders($readOnlyHeaders)
            ->postJson("/api/v1/olts/{$c600->id}/onus/1/1/5/state", ['active' => true])
            ->assertStatus(403);
    }

    public function test_save_config_clears_dirty_flag_and_masks_errors_across_families(): void
    {
        $zte = $this->seedZteOlt();
        SnmpOlt::markConfigChanged($zte->id);
        $this->assertNotNull($zte->fresh()->config_dirty_since);
        // markConfigSaved compares strictly against the save start time; move past the change second.
        $this->travel(2)->seconds();

        $cdata = $this->seedCDataGponOlt();
        $hsgq = SnmpOlt::create([
            'name' => 'OLT-HSGQ',
            'vendor' => 'HSGQ-G04L',
            'ip' => '10.40.0.50',
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'last_test_result' => ['ok' => true, 'system' => ['sys_descr' => 'HSGQ-G04L']],
        ]);
        $operator = User::factory()->create();

        $zteExec = Mockery::mock(ZteCliProvisioningExecutor::class);
        $zteExec->shouldReceive('saveConfig')->once()->andReturn(['ok' => true, 'output' => 'raw secret output', 'error' => null]);
        $this->app->instance(ZteCliProvisioningExecutor::class, $zteExec);

        $saveHeaders = $this->bearer($operator, ApiAbilities::forToken([ApiAbilities::OLT_CONFIG_SAVE], allOlts: true));
        $res = $this->withHeaders($saveHeaders)
            ->postJson("/api/v1/olts/{$zte->id}/config/save")
            ->assertOk()
            ->assertJsonPath('data.ok', true)
            ->assertJsonPath('data.saved', true)
            ->assertJsonMissingPath('data.output');

        $this->assertStringNotContainsString('raw secret output', $res->getContent());
        $this->assertNull($zte->fresh()->config_dirty_since);
        $this->assertDatabaseHas('audit_logs', ['event' => 'api.olt.config_saved', 'auditable_id' => $zte->id]);

        $cdataMock = Mockery::mock(CDataCliWriteService::class);
        $cdataMock->shouldReceive('saveConfig')->once()->andReturn(['ok' => false, 'output' => '', 'error' => 'save busy']);
        $this->app->instance(CDataCliWriteService::class, $cdataMock);

        SnmpOlt::markConfigChanged($cdata->id);
        $this->withHeaders($saveHeaders)
            ->postJson("/api/v1/olts/{$cdata->id}/config/save")
            ->assertStatus(422)
            ->assertJsonPath('data.ok', false)
            ->assertJsonPath('data.saved', false);
        $this->assertNotNull($cdata->fresh()->config_dirty_since);

        $hsgqMock = Mockery::mock(HsgqWebService::class);
        $hsgqMock->shouldReceive('saveConfig')->once()->andReturn(['ok' => true, 'error' => null]);
        $this->app->instance(HsgqWebService::class, $hsgqMock);

        $this->withHeaders($saveHeaders)
            ->postJson("/api/v1/olts/{$hsgq->id}/config/save")
            ->assertOk()
            ->assertJsonPath('data.saved', true);

        // Audit logs must never store CLI passwords.
        $auditDump = AuditLog::query()->get()->toJson();
        $this->assertStringNotContainsString('SuperSecretOltPass', $auditDump);
        $this->assertStringNotContainsString('CdataSecret99', $auditDump);
    }
}
