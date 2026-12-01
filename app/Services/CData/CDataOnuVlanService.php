<?php

namespace App\Services\CData;

use App\Models\SnmpOlt;
use App\Services\CData\Concerns\InteractsWithCDataCli;
use App\Support\SmartOltSupport;
use RuntimeException;

/**
 * Baca dan ubah native VLAN port ETH pada satu ONT C-Data GPON V3.x.
 *
 * Sintaks diverifikasi baca-saja terhadap firmware FD1604E-C1 V3.4.28_251209:
 *   config
 *   interface gpon 0/{slot}
 *   ont port native-vlan {port} {onuId} eth {ethPort} vlan {vlanId}
 *   end
 *
 * Batas keselamatan: layanan ini HANYA mengatur native VLAN port ETH ONT, bukan
 * profil GEM/TCONT, service-port global, maupun WAN/PPPoE di dalam router ONT.
 * Target VLAN wajib sudah terpetakan pada GEM/service-port ONT tersebut agar tidak
 * memutus layanan ke VLAN yang belum diprovision di OLT.
 */
class CDataOnuVlanService
{
    use InteractsWithCDataCli;

    /**
     * Baca native VLAN port ETH dan daftar VLAN yang sudah terpetakan pada satu ONT.
     *
     * @return array<string, mixed>
     */
    public function read(SnmpOlt $olt, int $slot, int $port, int $onuId, int $ethPort = 1): array
    {
        $this->assertSupported($olt);
        $this->assertCoordinates($slot, $port, $onuId, $ethPort);

        $outputs = $this->runReadCommands($olt, ['show current-config', 'show service-port all']);
        $configParsed = self::parseOnuConfig($outputs['show current-config'] ?? '', $slot, $port, $onuId);
        $servicePorts = self::parseServicePorts($outputs['show service-port all'] ?? '', $slot, $port, $onuId);

        // A user/native VLAN is usable only when its GEM is also bound to a live
        // service-port. The service-port VLAN alone is a network-side S-VLAN and
        // must not be mistaken for the customer's native VLAN (translation/QinQ).
        $serviceGems = array_column($servicePorts, 'gemport');
        $provisionedVlans = [];
        foreach ($configParsed['gem_user_vlans'] as $gemId => $vlans) {
            if (in_array($gemId, $serviceGems, true)) {
                $provisionedVlans = array_merge($provisionedVlans, $vlans);
            }
        }
        $provisionedVlans = array_values(array_unique($provisionedVlans));
        sort($provisionedVlans);

        $ethNativeVlans = $configParsed['eth_native_vlans'];

        return [
            'ok' => true,
            'vendor_family' => 'cdata_gpon',
            'scope' => 'eth_native_vlan',
            'slot' => $slot,
            'port' => $port,
            'onu_id' => $onuId,
            'eth_port' => $ethPort,
            'native_vlan' => $ethNativeVlans[$ethPort] ?? null,
            'eth_native_vlans' => $ethNativeVlans,
            'provisioned_vlans' => $provisionedVlans,
            'service_ports' => $servicePorts,
            'warnings' => [
                'C-Data GPON hanya mengubah native VLAN port ETH ONT; GEM/service-port dan konfigurasi WAN router ONT tidak diubah otomatis.',
            ],
        ];
    }

    /**
     * Ubah native VLAN satu port ETH ONT C-Data GPON secara sempit dengan verifikasi readback.
     *
     * @return array<string, mixed>
     */
    public function update(
        SnmpOlt $olt,
        int $slot,
        int $port,
        int $onuId,
        int $ethPort,
        int $vlanId,
        bool $dryRun = false,
    ): array {
        $this->assertSupported($olt);
        $this->assertCoordinates($slot, $port, $onuId, $ethPort);

        if ($vlanId < 1 || $vlanId > 4094) {
            throw new RuntimeException('VLAN ID harus berada di rentang 1–4094.');
        }

        $before = $this->read($olt, $slot, $port, $onuId, $ethPort);
        $provisioned = $before['provisioned_vlans'] ?? [];

        if (($before['native_vlan'] ?? null) === null) {
            return [
                'ok' => false,
                'dry_run' => $dryRun,
                'applied' => false,
                'verified' => false,
                'status' => 'rejected',
                'error' => "Native VLAN ETH {$ethPort} ONT ini tidak terbaca. Perubahan ditolak agar tidak menulis ke port yang belum terverifikasi.",
                'before' => $before,
            ];
        }

        if (! in_array($vlanId, $provisioned, true)) {
            return [
                'ok' => false,
                'dry_run' => $dryRun,
                'applied' => false,
                'verified' => false,
                'status' => 'rejected',
                'error' => $provisioned === []
                    ? "VLAN {$vlanId} ditolak karena ONT 0/{$slot}/{$port}:{$onuId} tidak memiliki pemetaan VLAN GEM/service-port yang terbaca di OLT."
                    : "VLAN {$vlanId} belum dipetakan pada GEM/service-port ONT ini (tersedia: ".implode(', ', $provisioned).').',
                'before' => $before,
            ];
        }

        $command = "ont port native-vlan {$port} {$onuId} eth {$ethPort} vlan {$vlanId}";
        $script = implode("\n", [
            'config',
            "interface gpon 0/{$slot}",
            $command,
            'end',
        ]);

        if ($dryRun) {
            return [
                'ok' => true,
                'dry_run' => true,
                'applied' => false,
                'verified' => false,
                'status' => 'dry_run',
                'script' => $script,
                'before' => $before,
                'target' => ['eth_port' => $ethPort, 'vlan_id' => $vlanId],
                'error' => null,
            ];
        }

        $write = $this->runWriteInGponInterface($olt, $slot, $command);
        if (! $write['ok']) {
            return [
                'ok' => false,
                'dry_run' => false,
                'applied' => false,
                'verified' => false,
                'status' => 'failed',
                'script' => $script,
                'before' => $before,
                'error' => $write['error'] ?? 'Perintah VLAN ONT ditolak OLT.',
            ];
        }

        try {
            $after = $this->read($olt, $slot, $port, $onuId, $ethPort);
        } catch (\Throwable $e) {
            return [
                'ok' => false,
                'dry_run' => false,
                'applied' => true,
                'verified' => false,
                'status' => 'applied_but_unverified',
                'script' => $script,
                'before' => $before,
                'after' => null,
                'error' => 'Perintah terkirim ke OLT, tetapi pembacaan ulang verifikasi gagal: '.$e->getMessage(),
            ];
        }

        if (($after['native_vlan'] ?? null) !== $vlanId) {
            return [
                'ok' => false,
                'dry_run' => false,
                'applied' => true,
                'verified' => false,
                'status' => 'applied_but_unverified',
                'script' => $script,
                'before' => $before,
                'after' => $after,
                'error' => sprintf(
                    'Perintah terkirim, tetapi readback ETH %d menunjukkan VLAN %s (bukan %d).',
                    $ethPort,
                    $after['native_vlan'] === null ? 'kosong' : (string) $after['native_vlan'],
                    $vlanId,
                ),
            ];
        }

        return [
            'ok' => true,
            'dry_run' => false,
            'applied' => true,
            'verified' => true,
            'status' => 'verified',
            'script' => $script,
            'before' => $before,
            'after' => $after,
            'error' => null,
        ];
    }

    /**
     * Parse baris konfigurasi satu ONT dari output `show current-config`.
     *
     * @return array{eth_native_vlans: array<int, int>, mapped_vlans: list<int>, gem_user_vlans: array<int, list<int>>}
     */
    public static function parseOnuConfig(string $raw, int $slot, int $port, int $onuId): array
    {
        $ethNativeVlans = [];
        $gemUserVlans = [];
        $inTargetSlot = false;

        foreach (preg_split('/\r?\n/', $raw) ?: [] as $line) {
            $clean = trim(preg_replace('/\x1b\[[0-9;]*[A-Za-z]|\x08/', '', $line) ?? $line);
            if ($clean === '') {
                continue;
            }

            if (preg_match('/^interface\s+gpon\s+0\/(\d+)$/i', $clean, $m) === 1) {
                $inTargetSlot = ((int) $m[1] === $slot);

                continue;
            }

            if ($inTargetSlot && preg_match('/^(interface\s+|exit$|!$)/i', $clean) === 1) {
                $inTargetSlot = false;

                continue;
            }

            if (! $inTargetSlot) {
                continue;
            }

            if (preg_match("/^ont\s+port\s+native-vlan\s+{$port}\s+{$onuId}\s+eth\s+(\d+)\s+vlan\s+(\d+)\b/i", $clean, $m) === 1) {
                $ethNativeVlans[(int) $m[1]] = (int) $m[2];

                continue;
            }

            if (preg_match("/^ont\s+gemport\s+mapping\s+{$port}\s+{$onuId}\s+(\d+)\s+\d+\s+vlan\s+(\d+)\b/i", $clean, $m) === 1) {
                $gemUserVlans[(int) $m[1]][] = (int) $m[2];

                continue;
            }

            // Record only user-vlan (or identical transparent VLAN), never translated S-VLAN.
            if (preg_match("/^ont\s+gemport\s+{$port}\s+{$onuId}\s+(\d+)\s+vlan\s+(\d+)\s+user-vlan\s+(\d+)\b/i", $clean, $m) === 1) {
                $gemUserVlans[(int) $m[1]][] = (int) $m[3];
            }
        }

        ksort($ethNativeVlans);
        ksort($gemUserVlans);
        $mappedVlans = [];
        foreach ($gemUserVlans as $gemId => $vlans) {
            $unique = array_values(array_unique($vlans));
            sort($unique);
            $gemUserVlans[$gemId] = $unique;
            $mappedVlans = array_merge($mappedVlans, $unique);
        }
        $mappedVlans = array_values(array_unique($mappedVlans));
        sort($mappedVlans);

        return [
            'eth_native_vlans' => $ethNativeVlans,
            'mapped_vlans' => $mappedVlans,
            'gem_user_vlans' => $gemUserVlans,
        ];
    }

    /**
     * Parse tabel `show service-port all` khusus satu ONT (`0/{slot}/{port}`, `ONT == $onuId`).
     *
     * @return list<array{index: int, vlan_id: int, port_id: string, onu_id: int, gemport: int, flow_type: string, flow_param: string, tag_action: string}>
     */
    public static function parseServicePorts(string $raw, int $slot, int $port, int $onuId): array
    {
        $rows = [];
        $targetPort = "0/{$slot}/{$port}";

        foreach (preg_split('/\r?\n/', $raw) ?: [] as $line) {
            $clean = trim(preg_replace('/\x1b\[[0-9;]*[A-Za-z]|\x08/', '', $line) ?? $line);
            if ($clean === '' || ! ctype_digit($clean[0])) {
                continue;
            }

            if (preg_match('/^(\d+)\s+(\d+)\s+(0\/\d+\/\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)/', $clean, $m) !== 1) {
                continue;
            }

            if ($m[3] !== $targetPort || (int) $m[4] !== $onuId) {
                continue;
            }

            $rows[] = [
                'index' => (int) $m[1],
                'vlan_id' => (int) $m[2],
                'port_id' => $m[3],
                'onu_id' => (int) $m[4],
                'gemport' => (int) $m[5],
                'flow_type' => $m[6],
                'flow_param' => $m[7],
                'tag_action' => $m[8],
            ];
        }

        return $rows;
    }

    /**
     * @param  list<string>  $commands
     * @return array<string, string>
     */
    protected function runReadCommands(SnmpOlt $olt, array $commands): array
    {
        $connection = $this->openCliSession($olt);
        $results = [];

        try {
            foreach ($commands as $command) {
                $out = $this->cliCommand($connection, $command, 25, true);
                if (($error = $this->cliDetectError($out)) !== null) {
                    throw new RuntimeException(__('cdata.cli_rejected', ['command' => $command, 'error' => $error]));
                }
                $results[$command] = $out;
            }
        } finally {
            $this->cliIacFilter = null;
            fclose($connection);
        }

        return $results;
    }

    /**
     * @return array{ok: bool, output: string, error: ?string}
     */
    protected function runWriteInGponInterface(SnmpOlt $olt, int $slot, string $command): array
    {
        $connection = $this->openCliSession($olt);
        $output = '';

        try {
            $configOut = $this->cliCommand($connection, 'config', 6);
            if (($error = $this->cliDetectError($configOut)) !== null) {
                throw new RuntimeException(__('cdata.cli_rejected', ['command' => 'config', 'error' => $error]));
            }

            $ifaceCmd = "interface gpon 0/{$slot}";
            $ifaceOut = $this->cliCommand($connection, $ifaceCmd, 6);
            if (($error = $this->cliDetectError($ifaceOut)) !== null) {
                throw new RuntimeException(__('cdata.cli_rejected', ['command' => $ifaceCmd, 'error' => $error]));
            }

            fwrite($connection, $command."\r\n");
            $output = $this->cliReadUntil($connection, '/#\s*$/', 15);
            $this->cliCommand($connection, 'end', 5);
        } finally {
            $this->cliIacFilter = null;
            fclose($connection);
        }

        $password = (string) $olt->cli_password;
        if ($password !== '') {
            $output = str_replace($password, '****', $output);
        }

        $error = $this->cliDetectError($output);

        return ['ok' => $error === null, 'output' => $output, 'error' => $error];
    }

    private function assertSupported(SnmpOlt $olt): void
    {
        $driver = SmartOltSupport::driverKey(
            $olt,
            data_get($olt->last_test_result, 'system.sys_descr'),
            data_get($olt->last_test_result, 'system.sys_object_id'),
        );

        if ($driver !== SmartOltSupport::DRIVER_CDATA_GPON || ! SmartOltSupport::hasCDataV3Cli($olt)) {
            throw new RuntimeException('Pengaturan native VLAN ONT C-Data hanya didukung pada OLT C-Data GPON firmware V3.');
        }
    }

    private function assertCoordinates(int $slot, int $port, int $onuId, int $ethPort): void
    {
        if ($slot < 0 || $port < 1 || $onuId < 1 || $ethPort < 1 || $ethPort > 8) {
            throw new RuntimeException('Koordinat ONT atau nomor port ETH (1–8) tidak valid.');
        }
    }
}
