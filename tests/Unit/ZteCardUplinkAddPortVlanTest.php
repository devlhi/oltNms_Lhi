<?php

namespace Tests\Unit;

use App\Models\SnmpOlt;
use App\Services\Snmp\OltSnmpClient;
use App\Services\ZteCardUplinkService;
use App\Services\ZteCliProvisioningExecutor;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Mockery;
use RuntimeException;
use Tests\TestCase;

class ZteCardUplinkAddPortVlanTest extends TestCase
{
    use RefreshDatabase;

    private function zteOlt(): SnmpOlt
    {
        return SnmpOlt::create([
            'name' => 'OLT-ZTE-UPLINK',
            'vendor' => 'ZTE C320',
            'ip' => '10.88.0.10',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_port' => 23,
            'cli_username' => 'admin',
            'cli_password' => 'secret',
        ]);
    }

    public function test_adds_port_vlan_without_autosave_and_verifies_readback(): void
    {
        $olt = $this->zteOlt();
        $executor = Mockery::mock(ZteCliProvisioningExecutor::class);
        $executor->shouldReceive('execute')
            ->once()
            ->with($olt, Mockery::on(function (string $script): bool {
                $this->assertStringContainsString('vlan 488', $script);
                $this->assertStringContainsString('interface gei_1/3/1', $script);
                $this->assertStringContainsString('switchport vlan 488 tag', $script);
                $this->assertStringNotContainsString("\nwrite", $script);

                return true;
            }))
            ->andReturn(['ok' => true, 'output' => 'OK', 'error' => null]);

        $executor->shouldReceive('execute')
            ->once()
            ->with($olt, 'show vlan port gei_1/3/1')
            ->andReturn([
                'ok' => true,
                'output' => "PortMode: trunk\nUntaggedVlan: 1\nTaggedVlan: 100,485-490\n",
                'error' => null,
            ]);

        $service = new ZteCardUplinkService($executor, Mockery::mock(OltSnmpClient::class));
        $result = $service->addPortVlan($olt, 'gei_1/3/1', 488);

        $this->assertTrue($result['ok']);
        $this->assertTrue($result['applied']);
        $this->assertTrue($result['verified']);
        $this->assertSame('verified', $result['status']);
        $this->assertSame(['100', '485-490'], $result['tagged_vlans']);
    }

    public function test_reports_applied_but_unverified_when_readback_misses_vlan(): void
    {
        $olt = $this->zteOlt();
        $executor = Mockery::mock(ZteCliProvisioningExecutor::class);
        $executor->shouldReceive('execute')
            ->once()
            ->with($olt, Mockery::type('string'))
            ->andReturn(['ok' => true, 'output' => 'OK', 'error' => null]);
        $executor->shouldReceive('execute')
            ->once()
            ->with($olt, 'show vlan port xgei_1/3/1')
            ->andReturn(['ok' => true, 'output' => "TaggedVlan: 100,200\n", 'error' => null]);

        $result = (new ZteCardUplinkService($executor, Mockery::mock(OltSnmpClient::class)))->addPortVlan($olt, 'xgei_1/3/1', 488);

        $this->assertFalse($result['ok']);
        $this->assertTrue($result['applied']);
        $this->assertFalse($result['verified']);
        $this->assertSame('applied_but_unverified', $result['status']);
    }

    public function test_rejects_invalid_interface_and_vlan_bounds_before_executor(): void
    {
        $olt = $this->zteOlt();
        $executor = Mockery::mock(ZteCliProvisioningExecutor::class);
        $executor->shouldNotReceive('execute');
        $service = new ZteCardUplinkService($executor, Mockery::mock(OltSnmpClient::class));

        foreach ([['gpon-olt_1/1/1', 100], ["gei_1/3/1\nreboot", 100], ['gei_1/3/1', 0], ['gei_1/3/1', 4095]] as [$iface, $vlan]) {
            try {
                $service->addPortVlan($olt, $iface, $vlan);
                $this->fail('Expected RuntimeException');
            } catch (RuntimeException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
