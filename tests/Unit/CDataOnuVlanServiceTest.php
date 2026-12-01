<?php

namespace Tests\Unit;

use App\Models\SnmpOlt;
use App\Services\CData\CDataOnuVlanService;
use RuntimeException;
use Tests\TestCase;

/** Recording fake: no socket, no device. */
class FakeCDataOnuVlanService extends CDataOnuVlanService
{
    /** @var list<array<int, string>> */
    public array $reads = [];

    /** @var list<string> */
    public array $writes = [];

    /** @var list<string> */
    public array $configs = [];

    public string $servicePorts = '';

    public bool $failWrite = false;

    public bool $throwOnSecondRead = false;

    protected function runReadCommands(SnmpOlt $olt, array $commands): array
    {
        $this->reads[] = $commands;
        if ($this->throwOnSecondRead && count($this->reads) > 1) {
            throw new RuntimeException('read failed');
        }

        $config = $this->configs[min(count($this->reads) - 1, count($this->configs) - 1)];

        return ['show current-config' => $config, 'show service-port all' => $this->servicePorts];
    }

    protected function runWriteInGponInterface(SnmpOlt $olt, int $slot, string $command): array
    {
        $this->writes[] = "{$slot}|{$command}";

        return $this->failWrite
            ? ['ok' => false, 'output' => '% Unknown command.', 'error' => 'unknown command']
            : ['ok' => true, 'output' => '', 'error' => null];
    }
}

class CDataOnuVlanServiceTest extends TestCase
{
    private const CONFIG_BEFORE = <<<'CFG'
interface gpon 0/1
ont add 1 1 sn-auth "HWTC00000001"
ont port native-vlan 1 1 eth 1 vlan 100
ont port native-vlan 1 2 eth 1 vlan 488
ont gemport mapping 1 1 1 1 vlan 100
ont gemport mapping 1 1 2 1 vlan 488
ont gemport 1 1 3 vlan 900 user-vlan 489 tag-action translate
exit
interface gpon 0/2
ont port native-vlan 1 1 eth 1 vlan 777
ont gemport mapping 1 1 1 1 vlan 777
exit
CFG;

    private const SERVICE_PORTS = <<<'SP'
 INDEX  VLAN  PORT     ONT  GEM   FLOW       FLOW         TAG                INNER  INNER  RX   TX   STATUS  METHOD  CONFIG
 1      100   0/1/1    1    1     vlan       100          transparent        -      -      -    -    up      auto    success
 2      488   0/1/1    1    2     vlan       488          transparent        -      -      -    -    up      auto    success
 3      900   0/1/1    1    3     vlan       900          translate          -      -      -    -    up      auto    success
 4      100   0/1/2    4    1     vlan       100          transparent        -      -      -    -    up      auto    success
SP;

    private function olt(): SnmpOlt
    {
        return new SnmpOlt([
            'name' => 'C-Data Lab',
            'vendor' => 'C-Data GPON 34592',
            'ip' => '10.10.0.2',
            'cli_transport' => 'telnet',
            'cli_username' => 'admin',
            'cli_password' => 'secret',
            'last_test_result' => ['panel' => ['device' => ['sw_version' => 'V3.4.28_251209']]],
        ]);
    }

    private function fake(string $after): FakeCDataOnuVlanService
    {
        $fake = new FakeCDataOnuVlanService;
        $fake->configs = [self::CONFIG_BEFORE, $after];
        $fake->servicePorts = self::SERVICE_PORTS;

        return $fake;
    }

    public function test_parses_only_target_onu_in_target_slot(): void
    {
        $parsed = CDataOnuVlanService::parseOnuConfig(self::CONFIG_BEFORE, 1, 1, 1);

        $this->assertSame([1 => 100], $parsed['eth_native_vlans']);
        $this->assertSame([100, 488, 489], $parsed['mapped_vlans']);

        $rows = CDataOnuVlanService::parseServicePorts(self::SERVICE_PORTS, 1, 1, 1);
        $this->assertSame([100, 488, 900], array_column($rows, 'vlan_id'));
    }

    public function test_read_intersects_gem_user_vlans_with_live_service_ports(): void
    {
        $result = $this->fake(self::CONFIG_BEFORE)->read($this->olt(), 1, 1, 1);

        $this->assertSame(100, $result['native_vlan']);
        // S-VLAN 900 is translated on GEM 3 (user-vlan 489), so 900 must NOT be offered as customer native VLAN.
        $this->assertSame([100, 488, 489], $result['provisioned_vlans']);
        $this->assertSame('eth_native_vlan', $result['scope']);
    }

    public function test_dry_run_builds_script_without_writing(): void
    {
        $fake = $this->fake(self::CONFIG_BEFORE);
        $result = $fake->update($this->olt(), 1, 1, 1, 1, 488, dryRun: true);

        $this->assertTrue($result['ok']);
        $this->assertSame('dry_run', $result['status']);
        $this->assertSame([], $fake->writes);
        $this->assertStringContainsString('ont port native-vlan 1 1 eth 1 vlan 488', $result['script']);
    }

    public function test_rejects_vlan_not_mapped_on_this_onu_or_svlan_only_without_writing(): void
    {
        $fake = $this->fake(self::CONFIG_BEFORE);
        foreach ([777, 900] as $disallowed) {
            $result = $fake->update($this->olt(), 1, 1, 1, 1, $disallowed);
            $this->assertFalse($result['ok']);
            $this->assertSame('rejected', $result['status']);
        }
        // ETH port 2 has no existing native-vlan line -> rejected fail-closed without writing.
        $noNative = $fake->update($this->olt(), 1, 1, 1, 2, 100);
        $this->assertFalse($noNative['ok']);
        $this->assertSame('rejected', $noNative['status']);
        $this->assertSame([], $fake->writes);
    }

    public function test_successful_write_is_verified_by_readback(): void
    {
        $after = str_replace('ont port native-vlan 1 1 eth 1 vlan 100', 'ont port native-vlan 1 1 eth 1 vlan 488', self::CONFIG_BEFORE);
        $fake = $this->fake($after);
        $result = $fake->update($this->olt(), 1, 1, 1, 1, 488);

        $this->assertTrue($result['ok']);
        $this->assertSame('verified', $result['status']);
        $this->assertSame(['1|ont port native-vlan 1 1 eth 1 vlan 488'], $fake->writes);
        $this->assertSame(488, $result['after']['native_vlan']);
    }

    public function test_readback_mismatch_is_reported_as_applied_but_unverified(): void
    {
        $fake = $this->fake(self::CONFIG_BEFORE);
        $result = $fake->update($this->olt(), 1, 1, 1, 1, 488);

        $this->assertFalse($result['ok']);
        $this->assertTrue($result['applied']);
        $this->assertSame('applied_but_unverified', $result['status']);
    }

    public function test_readback_failure_is_reported_as_applied_but_unverified(): void
    {
        $fake = $this->fake(self::CONFIG_BEFORE);
        $fake->throwOnSecondRead = true;
        $result = $fake->update($this->olt(), 1, 1, 1, 1, 488);

        $this->assertFalse($result['ok']);
        $this->assertTrue($result['applied']);
        $this->assertSame('applied_but_unverified', $result['status']);
    }

    public function test_device_rejection_is_failed_not_applied(): void
    {
        $fake = $this->fake(self::CONFIG_BEFORE);
        $fake->failWrite = true;
        $result = $fake->update($this->olt(), 1, 1, 1, 1, 488);

        $this->assertFalse($result['ok']);
        $this->assertFalse($result['applied']);
        $this->assertSame('failed', $result['status']);
    }

    public function test_rejects_invalid_input_and_unsupported_family(): void
    {
        $fake = $this->fake(self::CONFIG_BEFORE);

        foreach ([[1, 1, 1, 0, 100], [1, 1, 1, 9, 100], [1, 0, 1, 1, 100], [1, 1, 1, 1, 0], [1, 1, 1, 1, 4095]] as [$s, $p, $o, $e, $v]) {
            try {
                $fake->update($this->olt(), $s, $p, $o, $e, $v);
                $this->fail('Expected invalid input rejection.');
            } catch (RuntimeException) {
                $this->assertSame([], $fake->writes);
            }
        }

        $legacy = new SnmpOlt(['name' => 'old', 'vendor' => 'C-Data GPON 34592', 'ip' => '10.200.10.9']);
        $this->expectException(RuntimeException::class);
        $fake->read($legacy, 1, 1, 1);
    }
}
