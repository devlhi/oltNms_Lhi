<?php

namespace Tests\Feature\Api;

use App\Models\AuditLog;
use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\CData\CDataGponPortService;
use App\Services\CData\CDataOnuVlanService;
use App\Services\ZteCardUplinkService;
use App\Services\ZteCliProvisioningExecutor;
use App\Services\ZteOnuRunningConfigService;
use App\Support\ApiAbilities;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Mockery;
use Tests\TestCase;

class ApiVlanTest extends TestCase
{
    use RefreshDatabase;

    private const CONFIG = <<<'CFG'
interface gpon-onu_1/1/1:5
 name Customer
 tcont 1 profile DATA
 gemport 1 tcont 1
 gemport 2 tcont 1
 service-port 1 vport 1 user-vlan 100 vlan 100
 service-port 2 vport 2 user-vlan 900 vlan 900
pon-onu-mng gpon-onu_1/1/1:5
 service internet gemport 1 cos 0 vlan 100
 service management gemport 2 cos 0 vlan 900
 vlan port eth_0/1 mode tag vlan 100
 wan-ip 1 mode pppoe username fixture-user password fixture-ppp-secret vlan-profile DATA100 host 1
 wan-ip 2 mode dhcp vlan-profile MGMT900 host 2
 tr069-mgmt 1 state unlock
 tr069-mgmt 1 acs http://acs.example.test validate basic username fixture-acs-user password fixture-acs-secret
CFG;

    private function headers(?User $user = null, ?array $abilities = null): array
    {
        $token = ($user ?? User::factory()->create())->createToken('vlan-test', $abilities ?? ['*'])->plainTextToken;
        // Sanctum caches the resolved user per app instance; reset so each token is authenticated independently.
        $this->app['auth']->forgetGuards();

        return ['Authorization' => 'Bearer '.$token];
    }

    private int $ipSuffix = 10;

    private function olt(string $vendor = 'ZTE C320'): SnmpOlt
    {
        return SnmpOlt::create([
            'name' => $vendor, 'vendor' => $vendor, 'ip' => '192.0.2.'.$this->ipSuffix++,
            'snmp_read_community' => 'fixture-community', 'snmp_version' => 'v2c',
            'cli_transport' => 'telnet', 'cli_username' => 'fixture-user', 'cli_password' => 'fixture-cli-secret',
            'last_test_result' => [
                'ok' => true,
                'ports' => [['slot' => 1, 'port' => 1, 'name' => 'gpon-olt_1/1/1', 'pon_type' => 'gpon']],
                'port_onus' => ['1_1' => ['onus' => [['onu_id' => 5, 'serial_number' => 'ZTEGC1234567', 'vlan' => 100]]]],
                'panel' => ['device' => ['sw_version' => 'V3.4.28'], 'groups' => [
                    ['ports' => [['name' => 'xge 0/0/1'], ['name' => 'ge 0/0/2']]],
                ]],
            ],
        ]);
    }

    private function url(SnmpOlt $olt): string
    {
        return "/api/v1/olts/{$olt->id}/onus/1/1/5/vlan";
    }

    /** All live reads and device writes below are mocked; parser and delta builder remain real. */
    private function zteLive(string $after = self::CONFIG, bool $writeOk = true, bool $readbackFails = false): object
    {
        $running = Mockery::mock(ZteOnuRunningConfigService::class)->makePartial();
        $base = $running->parse(self::CONFIG);
        $next = $running->parse($after);
        $calls = (object) ['fetches' => 0, 'scripts' => [], 'profileReads' => 0];
        $running->shouldReceive('fetch')->andReturnUsing(function () use ($calls, $base, $next, $readbackFails): array {
            $calls->fetches++;
            if ($calls->fetches > 1 && $readbackFails) {
                throw new \RuntimeException('fixture readback failure');
            }

            return ['ok' => true, 'config' => $calls->fetches === 1 ? $base : $next, 'raw' => 'DO NOT RETURN RAW', 'error' => null];
        });
        $this->app->instance(ZteOnuRunningConfigService::class, $running);
        $executor = Mockery::mock(ZteCliProvisioningExecutor::class);
        $executor->shouldReceive('execute')->andReturnUsing(function (SnmpOlt $olt, string $script) use ($calls, $writeOk): array {
            if (str_contains($script, 'show gpon onu profile vlan')) {
                $calls->profileReads++;

                return ['ok' => true, 'error' => null, 'output' => implode("\n", [
                    'Profile name: DATA100', 'CVLAN: 100', 'Tag mode: tag', 'CVLAN priority: 0',
                    'Profile name: DATA200', 'CVLAN: 200', 'Tag mode: tag', 'CVLAN priority: 0',
                    'Profile name: MGMT900', 'CVLAN: 900', 'Tag mode: tag', 'CVLAN priority: 0',
                ])];
            }
            $calls->scripts[] = $script;

            return ['ok' => $writeOk, 'output' => 'fixture-cli-secret',
                'error' => $writeOk ? null : 'wan-ip 1 mode pppoe username fixture-user password fixture-ppp-secret'];
        });
        $executor->shouldNotReceive('saveConfig');
        $this->app->instance(ZteCliProvisioningExecutor::class, $executor);

        return $calls;
    }

    public function test_zte_read_masks_credentials_and_reports_service_scope(): void
    {
        $olt = $this->olt();
        $calls = $this->zteLive();
        $response = $this->withHeaders($this->headers())->getJson($this->url($olt))
            ->assertOk()->assertJsonPath('data.ok', true)->assertJsonPath('data.scope', 'service_vlan')
            ->assertJsonPath('data.flags.supports_eth_native_vlan', false)
            ->assertJsonPath('data.service_ports.1.vlan', 900)->assertJsonMissingPath('data.raw');
        foreach (['fixture-ppp-secret', 'fixture-acs-secret', 'fixture-cli-secret', 'DO NOT RETURN RAW'] as $secret) {
            $this->assertStringNotContainsString($secret, $response->getContent());
        }
        $this->assertSame([], $calls->scripts);
    }

    public function test_dry_run_uses_server_baseline_and_never_executes_or_marks_dirty(): void
    {
        $olt = $this->olt();
        $before = $olt->last_test_result;
        $calls = $this->zteLive();
        $response = $this->withHeaders($this->headers())->postJson($this->url($olt), [
            'vlan_id' => 200, 'service_port_id' => 1, 'dry_run' => true, 'expected_serial' => 'ZTEGC1234567',
        ])->assertOk()->assertJsonPath('data.status', 'dry_run')->assertJsonPath('data.applied', false);
        $script = $response->json('data.script');
        $this->assertStringContainsString('service-port 1 vport 1 user-vlan 200 vlan 200', $script);
        $this->assertStringNotContainsString('service-port 2', $script);
        $this->assertStringNotContainsString('no service management', $script);
        $this->assertStringContainsString('password ******** vlan-profile DATA200', $script);
        $this->assertStringNotContainsString('fixture-ppp-secret', $response->getContent());
        $this->assertStringNotContainsString('fixture-acs-secret', $response->getContent());
        $this->assertSame([], $calls->scripts);
        $this->assertSame($before, $olt->fresh()->last_test_result);
        $this->assertNull($olt->fresh()->config_dirty_since);
    }

    public function test_wan_selector_maps_one_service_and_readback_verifies_full_config(): void
    {
        $olt = $this->olt();
        $after = str_replace(['user-vlan 100 vlan 100', 'cos 0 vlan 100', 'mode tag vlan 100', 'vlan-profile DATA100'],
            ['user-vlan 200 vlan 200', 'cos 0 vlan 200', 'mode tag vlan 200', 'vlan-profile DATA200'], self::CONFIG);
        $calls = $this->zteLive($after);
        $response = $this->withHeaders($this->headers())->postJson($this->url($olt), ['vlan_id' => 200, 'wan_id' => 1])
            ->assertOk()->assertJsonPath('data.status', 'verified')->assertJsonPath('data.applied', true)
            ->assertJsonPath('data.verified', true)->assertJsonPath('data.after.service_ports.1.vlan', 900);
        $this->assertCount(1, $calls->scripts);
        $this->assertStringContainsString('password fixture-ppp-secret vlan-profile DATA200', $calls->scripts[0]);
        $this->assertStringNotContainsString('tr069-mgmt', $calls->scripts[0]);
        $this->assertStringNotContainsString('no service-port 2', $calls->scripts[0]);
        $this->assertNotNull($olt->fresh()->config_dirty_since);
        foreach (['fixture-ppp-secret', 'fixture-acs-secret', 'fixture-cli-secret'] as $secret) {
            $this->assertStringNotContainsString($secret, $response->getContent());
            $this->assertStringNotContainsString($secret, AuditLog::all()->toJson());
        }
    }

    public function test_multi_service_missing_selector_conflicting_selectors_and_client_baseline_are_rejected(): void
    {
        $olt = $this->olt();
        $calls = $this->zteLive();
        $headers = $this->headers();
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 200])->assertStatus(422);
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 200, 'service_port_id' => 1, 'wan_id' => 2])->assertStatus(422);
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 200, 'baseline' => ['primary_vlan' => 99]])
            ->assertStatus(422)->assertJsonValidationErrors('baseline');
        $this->assertSame([], $calls->scripts);
        $this->assertNull($olt->fresh()->config_dirty_since);
    }

    public function test_failed_execution_reports_possible_partial_change_without_cache_mutation(): void
    {
        $olt = $this->olt();
        $before = $olt->last_test_result;
        $calls = $this->zteLive(writeOk: false);
        $response = $this->withHeaders($this->headers())->postJson($this->url($olt), ['vlan_id' => 200, 'service_port_id' => 1])
            ->assertStatus(422)->assertJsonPath('data.ok', false)->assertJsonPath('data.status', 'failed')
            ->assertJsonPath('data.may_have_changed', true);
        $this->assertSame($before, $olt->fresh()->last_test_result);
        $this->assertStringNotContainsString('fixture-ppp-secret', $response->getContent());
        $this->assertCount(1, $calls->scripts);
    }

    public function test_readback_mismatch_is_applied_but_unverified_without_cache_mutation(): void
    {
        $olt = $this->olt();
        $before = $olt->last_test_result;
        $this->zteLive();
        $this->withHeaders($this->headers())->postJson($this->url($olt), ['vlan_id' => 200, 'service_port_id' => 1])
            ->assertStatus(422)->assertJsonPath('data.status', 'applied_but_unverified')
            ->assertJsonPath('data.applied', true)->assertJsonPath('data.verified', false);
        $this->assertSame($before, $olt->fresh()->last_test_result);
    }

    public function test_successful_write_followed_by_readback_error_is_not_reported_as_unapplied(): void
    {
        $olt = $this->olt();
        $this->zteLive(readbackFails: true);
        $this->withHeaders($this->headers())->postJson($this->url($olt), ['vlan_id' => 200, 'service_port_id' => 1])
            ->assertStatus(422)->assertJsonPath('data.applied', true)->assertJsonPath('data.status', 'applied_but_unverified');
    }

    public function test_profile_conflicts_fail_closed(): void
    {
        $olt = $this->olt();
        $base = Mockery::mock(ZteOnuRunningConfigService::class)->makePartial();
        $config = $base->parse(self::CONFIG);
        $config['onu_profile'] = 'LOCKED';
        $base->shouldReceive('fetch')->andReturn(['ok' => true, 'config' => $config]);
        $this->zteLive();
        $this->app->instance(ZteOnuRunningConfigService::class, $base);
        $this->withHeaders($this->headers())->postJson($this->url($olt), ['vlan_id' => 200, 'service_port_id' => 1])
            ->assertStatus(422)->assertJsonPath('data.error_code', 'profile_locked')->assertJsonPath('data.applied', false);
        $this->assertNull($olt->fresh()->config_dirty_since);
    }

    public function test_target_snapshot_serial_capabilities_and_vlan_range_fail_before_device_io(): void
    {
        $olt = $this->olt();
        $noReads = Mockery::mock(ZteOnuRunningConfigService::class);
        $noReads->shouldNotReceive('fetch');
        $this->app->instance(ZteOnuRunningConfigService::class, $noReads);
        $headers = $this->headers();
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 200, 'expected_serial' => 'WRONG'])->assertStatus(422);
        $this->withHeaders($headers)->postJson(str_replace('/1/1/5/', '/1/1/99/', $this->url($olt)), ['vlan_id' => 200])->assertStatus(422);
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 4095])->assertStatus(422)->assertJsonValidationErrors('vlan_id');
        $c600 = $this->olt('ZTE C600');
        $this->withHeaders($headers)->postJson($this->url($c600), ['vlan_id' => 200])->assertStatus(422);
        $snapshot = $olt->last_test_result;
        $snapshot['ports'][0]['pon_type'] = 'epon';
        $olt->forceFill(['last_test_result' => $snapshot])->save();
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 200])->assertStatus(422);
    }

    public function test_cdata_native_read_and_update_delegate_with_explicit_eth_port_only(): void
    {
        $olt = $this->olt('C-Data GPON 34592');
        $native = ['ok' => true, 'eth_port' => 2, 'native_vlan' => 100, 'eth_native_vlans' => [2 => 100],
            'provisioned_vlans' => [100, 200], 'service_ports' => [], 'warnings' => ['Native only']];
        $cdata = Mockery::mock(CDataOnuVlanService::class);
        $cdata->shouldReceive('read')->once()->withArgs(fn ($o, $s, $p, $id, $eth) => $s === 1 && $p === 1 && $id === 5 && $eth === 2)->andReturn($native);
        $cdata->shouldReceive('update')->once()->withArgs(fn ($o, $s, $p, $id, $eth, $vlan, $dry) => $eth === 2 && $vlan === 200 && $dry)
            ->andReturn(['ok' => true, 'dry_run' => true, 'applied' => false, 'verified' => false, 'status' => 'dry_run',
                'before' => $native, 'script' => 'fixture native preview']);
        $this->app->instance(CDataOnuVlanService::class, $cdata);
        $headers = $this->headers();
        $this->withHeaders($headers)->getJson($this->url($olt).'?eth_port=2')->assertOk()
            ->assertJsonPath('data.scope', 'eth_native_vlan')->assertJsonPath('data.flags.supports_wan_vlan', false);
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 200, 'eth_port' => 2, 'dry_run' => true])
            ->assertOk()->assertJsonPath('data.status', 'dry_run');
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 200, 'wan_id' => 1])->assertStatus(422);
    }

    public function test_cdata_native_unprovisioned_vlan_fails_and_readback_mismatch_is_honest(): void
    {
        $olt = $this->olt('C-Data GPON 34592');
        $cdata = Mockery::mock(CDataOnuVlanService::class);
        $cdata->shouldReceive('update')->twice()->andReturn(
            ['ok' => false, 'applied' => false, 'verified' => false, 'status' => 'rejected', 'error' => 'unprovisioned'],
            ['ok' => false, 'applied' => true, 'verified' => false, 'status' => 'applied_but_unverified', 'error' => 'read failed'],
        );
        $this->app->instance(CDataOnuVlanService::class, $cdata);
        $headers = $this->headers();
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 201])->assertStatus(422)->assertJsonPath('data.status', 'rejected');
        $this->withHeaders($headers)->postJson($this->url($olt), ['vlan_id' => 200])->assertStatus(422)
            ->assertJsonPath('data.applied', true)->assertJsonPath('data.status', 'applied_but_unverified');
        $this->assertSame(100, data_get($olt->fresh()->last_test_result, 'port_onus.1_1.onus.0.vlan'));
    }

    public function test_cdata_olt_vlan_list_create_and_partial_tag_failure_are_reported(): void
    {
        $olt = $this->olt('C-Data GPON 34592');
        $service = Mockery::mock(CDataGponPortService::class);
        $service->shouldReceive('vlans')->once()->andReturn([['id' => 100]]);
        $service->shouldReceive('createVlan')->once()->withArgs(fn ($o, $v, $d) => $v === 200 && $d === 'DATA200')
            ->andReturn(['ok' => true, 'error' => null, 'output' => 'DO NOT RETURN', 'vlan' => ['id' => 200]]);
        $service->shouldReceive('tagPortVlan')->once()->withArgs(fn ($o, $k, $s, $p, $v) => $k === 'xge' && $s === 0 && $p === 1 && $v === 200)
            ->andReturn(['ok' => true, 'already' => false, 'tagged' => ['100', '200']]);
        $service->shouldReceive('tagPortVlan')->once()->withArgs(fn ($o, $k, $s, $p, $v) => $k === 'ge' && $p === 2)
            ->andReturn(['ok' => false, 'already' => false, 'error' => 'rejected']);
        $this->app->instance(CDataGponPortService::class, $service);
        $headers = $this->headers();
        $this->withHeaders($headers)->getJson("/api/v1/olts/{$olt->id}/vlans")->assertOk()->assertJsonPath('data.vlans.0.id', 100);
        $response = $this->withHeaders($headers)->postJson("/api/v1/olts/{$olt->id}/vlans", [
            'vlan_id' => 200, 'description' => 'DATA200', 'ports' => ['xge 0/0/1', 'ge 0/0/2'],
        ])->assertStatus(422)->assertJsonPath('data.created', true)->assertJsonPath('data.partial_failure', true)
            ->assertJsonCount(1, 'data.tagged')->assertJsonCount(1, 'data.failed')->assertJsonPath('data.saved', false);
        $this->assertStringNotContainsString('DO NOT RETURN', $response->getContent());
        $this->assertNotNull($olt->fresh()->config_dirty_since);
    }

    public function test_olt_vlan_permission_raw_interface_and_invalid_kind_fail_closed(): void
    {
        $olt = $this->olt('C-Data GPON 34592');
        $partner = User::factory()->partner()->create();
        $partner->partnerOlts()->attach($olt);
        $this->withHeaders($this->headers($partner))->postJson("/api/v1/olts/{$olt->id}/vlans", ['vlan_id' => 200])->assertForbidden();
        $headers = $this->headers();
        $this->withHeaders($headers)->postJson("/api/v1/olts/{$olt->id}/ports/xge/0/1/vlan", ['vlan_id' => 200, 'interface' => 'other'])
            ->assertStatus(422)->assertJsonValidationErrors('interface');
        $this->withHeaders($headers)->postJson("/api/v1/olts/{$olt->id}/ports/gpon/1/1/vlan", ['vlan_id' => 200])->assertStatus(422);
        $this->withHeaders($headers)->postJson("/api/v1/olts/{$olt->id}/ports/xge/0/99/vlan", ['vlan_id' => 200])->assertStatus(422);
    }

    public function test_zte_tag_resolves_interface_server_side_and_uses_no_save_method(): void
    {
        $olt = $this->olt();
        $service = Mockery::mock(ZteCardUplinkService::class);
        $service->shouldReceive('getStoredUplinkInterfaces')->twice()->andReturn([
            ['interface' => 'xgei_1/4/2', 'slot' => 4, 'port' => 2],
        ]);
        $service->shouldReceive('addPortVlan')->twice()->withArgs(fn ($o, $i, $v) => $i === 'xgei_1/4/2' && $v === 200)->andReturn(
            ['ok' => true, 'applied' => true, 'verified' => true, 'status' => 'verified', 'tagged_vlans' => ['100', '200']],
            ['ok' => false, 'applied' => true, 'verified' => false, 'status' => 'applied_but_unverified'],
        );
        $service->shouldNotReceive('addAndTagVlan');
        $this->app->instance(ZteCardUplinkService::class, $service);
        $headers = $this->headers();
        $this->withHeaders($headers)->postJson("/api/v1/olts/{$olt->id}/ports/xgei/4/2/vlan", ['vlan_id' => 200])
            ->assertOk()->assertJsonPath('data.interface', 'xgei_1/4/2')->assertJsonPath('data.saved', false);
        $this->withHeaders($headers)->postJson("/api/v1/olts/{$olt->id}/ports/xgei/4/2/vlan", ['vlan_id' => 200])
            ->assertStatus(422)->assertJsonPath('data.applied', true)->assertJsonPath('data.status', 'applied_but_unverified');
        $this->withHeaders($headers)->getJson("/api/v1/olts/{$olt->id}/vlans")->assertStatus(422);
    }

    public function test_bearer_scope_demo_and_permissions_are_enforced(): void
    {
        $olt = $this->olt();
        $operator = User::factory()->create();
        $this->withHeaders($this->headers($operator, ApiAbilities::forToken([ApiAbilities::OLT_READ], allOlts: true)))
            ->postJson($this->url($olt), ['vlan_id' => 200])->assertForbidden();
        $this->withHeaders($this->headers($operator, ApiAbilities::forToken([ApiAbilities::ONU_VLAN], [])))
            ->postJson($this->url($olt), ['vlan_id' => 200])->assertNotFound();
        $demo = User::factory()->demo()->create();
        $demoOlt = $this->olt();
        $demoOlt->forceFill(['is_demo' => true])->save();
        $this->withHeaders($this->headers($demo))->postJson($this->url($demoOlt), ['vlan_id' => 200])->assertForbidden();
    }
}
