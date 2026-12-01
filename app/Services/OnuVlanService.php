<?php

namespace App\Services;

use App\Models\AcsSetting;
use App\Models\SnmpOlt;
use App\Services\CData\CDataOnuVlanService;
use App\Support\SmartOltSupport;
use App\Support\ZteEpon;
use RuntimeException;

/** Narrow per-ONT VLAN changes. No client baseline, global profile edits or automatic save. */
class OnuVlanService
{
    public function __construct(
        private readonly ZteOnuRunningConfigService $runningConfig,
        private readonly ZteOnuReconfigureScriptBuilder $builder,
        private readonly ZteCliProvisioningExecutor $executor,
        private readonly CDataOnuVlanService $cdata,
        private readonly ZteProfileCatalogService $profiles,
    ) {}

    /** @return array<string, mixed> */
    public function read(SnmpOlt $olt, int $slot, int $port, int $onuId, int $ethPort = 1, ?string $expectedSerial = null): array
    {
        $family = $this->supportedFamily($olt, $slot, $port);
        $onu = $this->snapshotTarget($olt, $slot, $port, $onuId, $expectedSerial);
        if ($family === 'cdata_gpon') {
            return $this->cdataRead($this->cdata->read($olt, $slot, $port, $onuId, $ethPort))
                + $this->identity($slot, $port, $onuId, $onu);
        }

        return $this->zteRead($this->fetch($olt, $slot, $port, $onuId))
            + $this->identity($slot, $port, $onuId, $onu);
    }

    /** @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public function update(SnmpOlt $olt, int $slot, int $port, int $onuId, array $options): array
    {
        $family = $this->supportedFamily($olt, $slot, $port);
        $onu = $this->snapshotTarget($olt, $slot, $port, $onuId, $options['expected_serial'] ?? null);
        $vlanId = (int) $options['vlan_id'];
        $dryRun = (bool) ($options['dry_run'] ?? false);
        if ($vlanId < 1 || $vlanId > 4094) {
            throw new RuntimeException('VLAN ID harus berada di rentang 1–4094.');
        }

        if ($family === 'cdata_gpon') {
            foreach (['service_port_id', 'wan_id', 'vlan_profile'] as $key) {
                if (isset($options[$key])) {
                    throw new RuntimeException('C-Data hanya mendukung eth_port/native VLAN, bukan WAN/GEM/service-port.');
                }
            }
            // All C-Data commands, mapping checks, preview and readback belong to the native service.
            $result = $this->cdata->update($olt, $slot, $port, $onuId, (int) ($options['eth_port'] ?? 1), $vlanId, $dryRun);
            $payload = array_intersect_key($result, array_flip([
                'ok', 'dry_run', 'applied', 'verified', 'status', 'target',
            ]));
            $payload['script'] = AcsSetting::maskScript($result['script'] ?? null);
            $payload['before'] = isset($result['before']) ? $this->cdataRead($result['before']) : null;
            $payload['after'] = isset($result['after']) ? $this->cdataRead($result['after']) : null;
            // Do not expose device output or exception details returned by the transport.
            $payload['error'] = ($result['ok'] ?? false) ? null : match ($result['status'] ?? '') {
                'rejected' => 'Native VLAN tidak terbaca atau VLAN target belum dipetakan pada ONT/port ETH ini.',
                'applied_but_unverified' => 'Perintah terkirim, tetapi native VLAN belum terverifikasi oleh readback.',
                default => 'Perubahan native VLAN gagal; periksa ulang konfigurasi perangkat.',
            };
            $payload['requires_save'] = (bool) ($result['applied'] ?? false);

            return $payload + $this->scope($family) + $this->identity($slot, $port, $onuId, $onu);
        }

        if (isset($options['eth_port'])) {
            throw new RuntimeException('eth_port hanya untuk native VLAN C-Data; gunakan service_port_id atau wan_id pada ZTE.');
        }

        $baseline = $this->fetch($olt, $slot, $port, $onuId);
        $target = $this->target($olt, $baseline, $options);
        $delta = $this->builder->build($baseline, $target, [
            'onu_iface' => SmartOltSupport::onuInterfaceId($slot, $port, $onuId),
        ]);
        // Preview is generated and masked BEFORE any write. Never return the baseline or transport output.
        $payload = $this->scope($family) + $this->identity($slot, $port, $onuId, $onu) + [
            'ok' => false,
            'dry_run' => $dryRun,
            'applied' => false,
            'verified' => false,
            'requires_save' => false,
            'script' => AcsSetting::maskScript($delta['script']),
            'before' => $this->zteRead($baseline),
            'after' => null,
            'target' => ['vlan_id' => $vlanId, 'service_port_id' => $options['service_port_id'] ?? null, 'wan_id' => $options['wan_id'] ?? null],
            'error' => null,
        ];
        if (($delta['profile_conflicts'] ?? []) !== []) {
            return array_replace($payload, ['status' => 'rejected', 'error_code' => 'profile_locked',
                'error' => 'Perubahan diblokir oleh onu-profile; profil bersama tidak diubah atau dilepas.']);
        }
        if ($delta['script'] === '') {
            return array_replace($payload, ['ok' => true, 'verified' => true, 'status' => 'no_change', 'after' => $payload['before']]);
        }
        if ($dryRun) {
            return array_replace($payload, ['ok' => true, 'status' => 'dry_run']);
        }

        try {
            $write = $this->executor->execute($olt, $delta['script']);
        } catch (\Throwable) {
            $write = ['ok' => false];
        }
        if (! ($write['ok'] ?? false)) {
            // CLI deltas are not transactions: an earlier line may have been accepted.
            return array_replace($payload, ['status' => 'failed', 'applied' => null, 'may_have_changed' => true,
                'requires_save' => true, 'error' => 'Eksekusi gagal; sebagian perintah mungkin sudah diterapkan. Baca ulang konfigurasi OLT.']);
        }

        $payload = array_replace($payload, ['applied' => true, 'requires_save' => true, 'status' => 'applied_but_unverified',
            'error' => 'Perintah terkirim, tetapi perubahan atau layanan lain belum terverifikasi oleh readback.']);
        try {
            $after = $this->fetch($olt, $slot, $port, $onuId);
            $payload['after'] = $this->zteRead($after);
            // A full canonical parsed-config comparison also checks credentials and unrelated services.
            // Compare by value, not producer row order; unknown extra management stays unchanged.
            if ($this->canonical($target) !== $this->canonical($after)) {
                return $payload;
            }
        } catch (\Throwable) {
            return $payload;
        }

        // No DB VLAN cache mutation: reads remain live, failures never overwrite snapshot data.
        return array_replace($payload, ['ok' => true, 'verified' => true, 'status' => 'verified', 'error' => null]);
    }

    /** Derive exactly one service from the live shape, never assuming WAN ID = GEM/vport ID.
     * @param  array<string, mixed>  $base
     * @param  array<string, mixed>  $options
     * @return array<string, mixed>
     */
    private function target(SnmpOlt $olt, array $base, array $options): array
    {
        $sps = $base['service_ports'] ?? [];
        $wans = $base['wan_ips'] ?? [];
        if ($sps === []) {
            throw new RuntimeException('Tidak ada service-port live yang dapat diubah.');
        }
        $spId = $options['service_port_id'] ?? null;
        $wanId = $options['wan_id'] ?? null;
        if ($spId === null && $wanId === null && (count($sps) !== 1 || count($wans) > 1)) {
            throw new RuntimeException('Multi-service: pilih service_port_id atau wan_id secara eksplisit.');
        }
        $hasWanProfiles = array_filter($wans, static fn (array $wan): bool => filled($wan['vlan_profile'] ?? null)) !== [];
        $catalog = ($hasWanProfiles || isset($options['vlan_profile'])) ? $this->liveProfiles($olt) : [];
        $wanIndex = $wanId === null ? null : $this->uniqueIndex($wans, 'id', $wanId);
        $spIndex = $spId === null ? null : $this->uniqueIndex($sps, 'id', $spId);

        if ($spIndex === null && $wanIndex !== null) {
            $oldProfile = $this->profileNamed($catalog, (string) ($wans[$wanIndex]['vlan_profile'] ?? ''));
            $spIndex = $this->onlyIndex(array_keys(array_filter($sps,
                fn (array $sp): bool => $this->customerVlan($sp) === (int) $oldProfile['vlan'])));
        }
        $spIndex ??= $this->onlyIndex(array_keys($sps));
        $oldVlan = $this->customerVlan($sps[$spIndex]);
        if ($oldVlan < 1 || $oldVlan > 4094) {
            throw new RuntimeException('Mapping VLAN layanan tidak lengkap; perubahan ditolak.');
        }
        // Same customer VLAN on another service cannot be changed without affecting shared UNI/WAN bindings.
        foreach ($sps as $index => $sp) {
            if ($index !== $spIndex && $this->customerVlan($sp) === $oldVlan) {
                throw new RuntimeException('VLAN dipakai beberapa service-port; relasi layanan tidak unik.');
            }
        }
        if ($hasWanProfiles) {
            $candidates = [];
            foreach ($wans as $index => $wan) {
                if (blank($wan['vlan_profile'] ?? null)) {
                    continue;
                }
                $profile = $this->profileNamed($catalog, (string) $wan['vlan_profile']);
                if ((int) $profile['vlan'] === $oldVlan) {
                    $candidates[] = $index;
                }
            }
            if ($wanIndex === null && $candidates !== []) {
                $wanIndex = $this->onlyIndex($candidates);
            } elseif ($wanIndex !== null && ! in_array($wanIndex, $candidates, true)) {
                throw new RuntimeException('wan_id dan service_port_id tidak menunjuk layanan VLAN yang sama.');
            } elseif (count($sps) === 1 && $candidates === []) {
                throw new RuntimeException('Relasi WAN/profile VLAN dan service-port tidak dapat diverifikasi.');
            }
        } elseif ($wanIndex !== null && count($sps) > 1 && $spId === null) {
            throw new RuntimeException('WAN tidak memiliki vlan-profile; tentukan service_port_id secara eksplisit.');
        }

        $target = $base;
        $newVlan = (int) $options['vlan_id'];
        $mode = strtolower((string) ($sps[$spIndex]['mode'] ?? 'tag'));
        if (! in_array($mode, ['tag', 'transparent', 'untagged'], true)) {
            throw new RuntimeException('Mode service-port tidak didukung.');
        }
        // Translated customer/network VLAN contracts need two explicit VLANs; do not guess.
        if ($mode === 'tag' && (int) ($sps[$spIndex]['user_vlan'] ?? 0) !== (int) ($sps[$spIndex]['vlan'] ?? 0)) {
            throw new RuntimeException('Service-port memakai translasi VLAN; endpoint vlan_id tunggal tidak mengubah translasi.');
        }
        if ($mode !== 'untagged') {
            $target['service_ports'][$spIndex]['user_vlan'] = $newVlan;
        }
        if ($mode !== 'transparent') {
            $target['service_ports'][$spIndex]['vlan'] = $newVlan;
        }

        // Match management service by BOTH original VLAN and GEM/vport, never by arbitrary first row.
        $serviceIndices = [];
        foreach ($base['services'] ?? [] as $index => $service) {
            if ((int) ($service['gem'] ?? 0) === (int) ($sps[$spIndex]['vport'] ?? 0)
                && (int) ($service['vlan'] ?? 0) === $oldVlan) {
                $serviceIndices[] = $index;
            }
        }
        if (count($serviceIndices) > 1) {
            throw new RuntimeException('Relasi service GEM/VLAN tidak unik; perubahan ditolak.');
        }
        foreach ($serviceIndices as $index) {
            $target['services'][$index]['vlan'] = $newVlan;
        }
        // Explicit original VLAN on UNI is unambiguous because no other service shares oldVlan.
        foreach ($base['vlan_ports'] ?? [] as $index => $uni) {
            foreach (['vlan', 'def_vlan'] as $field) {
                if ((int) ($uni[$field] ?? 0) === $oldVlan) {
                    if (! in_array(strtolower((string) ($uni['mode'] ?? '')), ['tag', 'hybrid'], true)) {
                        throw new RuntimeException('Mapping UNI VLAN tidak didukung untuk perubahan sempit ini.');
                    }
                    $target['vlan_ports'][$index][$field] = $newVlan;
                }
            }
        }
        if ($wanIndex !== null && $oldVlan !== $newVlan && filled($wans[$wanIndex]['vlan_profile'] ?? null)) {
            $oldProfile = $this->profileNamed($catalog, (string) $wans[$wanIndex]['vlan_profile']);
            $candidates = array_values(array_filter($catalog, static fn (array $profile): bool => (int) ($profile['vlan'] ?? 0) === $newVlan
                && ($profile['params'] ?? []) === ($oldProfile['params'] ?? [])
                && (! isset($options['vlan_profile']) || $options['vlan_profile'] === $profile['name'])));
            if (count($candidates) !== 1) {
                throw new RuntimeException('Tidak ada satu VLAN profile live yang cocok (VLAN/mode/prioritas); profil bersama tidak akan dibuat/diubah.');
            }
            $target['wan_ips'][$wanIndex]['vlan_profile'] = $candidates[0]['name'];
        } elseif (isset($options['vlan_profile'])) {
            throw new RuntimeException('vlan_profile hanya dapat memilih profil live saat VLAN WAN berubah.');
        }
        $target['primary_vlan'] = $this->primaryVlan($target);

        return $target;
    }

    /** @return list<array<string, mixed>> */
    private function liveProfiles(SnmpOlt $olt): array
    {
        $read = $this->executor->execute($olt, "terminal length 0\nshow gpon onu profile vlan");
        if (! ($read['ok'] ?? false)) {
            throw new RuntimeException('Katalog VLAN profile live tidak terbaca; perubahan ditolak.');
        }

        return array_values(array_filter($this->profiles->parse((string) ($read['output'] ?? '')),
            static fn (array $profile): bool => ($profile['profile_type'] ?? '') === 'vlan'));
    }

    /** @param list<array<string,mixed>> $profiles
     * @return array<string,mixed>
     */
    private function profileNamed(array $profiles, string $name): array
    {
        $matches = array_values(array_filter($profiles, static fn (array $profile): bool => $profile['name'] === $name));
        if ($name === '' || count($matches) !== 1) {
            throw new RuntimeException('VLAN profile WAN tidak unik/tidak ditemukan di katalog live.');
        }

        return $matches[0];
    }

    /** @param array<string,mixed> $sp */
    private function customerVlan(array $sp): int
    {
        return (int) ((strtolower((string) ($sp['mode'] ?? 'tag')) === 'untagged') ? ($sp['vlan'] ?? 0) : ($sp['user_vlan'] ?? 0));
    }

    /** @param array<int,array<string,mixed>> $rows */
    private function uniqueIndex(array $rows, string $field, int $value): int
    {
        return $this->onlyIndex(array_keys(array_filter($rows, static fn (array $row): bool => (int) ($row[$field] ?? 0) === $value)));
    }

    /** @param list<int> $indices */
    private function onlyIndex(array $indices): int
    {
        if (count($indices) !== 1) {
            throw new RuntimeException('Selector layanan tidak ditemukan atau tidak unik pada running-config live.');
        }

        return $indices[0];
    }

    /** @return array<string,mixed> */
    private function fetch(SnmpOlt $olt, int $slot, int $port, int $onuId): array
    {
        $live = $this->runningConfig->fetch($olt, $slot, $port, $onuId);
        if (! ($live['ok'] ?? false) || ! is_array($live['config'] ?? null)) {
            throw new RuntimeException('Running-config ONU tidak terbaca; perubahan ditolak.');
        }

        return $live['config'];
    }

    /** @return array<string,mixed> */
    private function snapshotTarget(SnmpOlt $olt, int $slot, int $port, int $onuId, ?string $expectedSerial): array
    {
        $onus = data_get($olt->last_test_result, "port_onus.{$slot}_{$port}.onus", []);
        $matches = array_values(array_filter(is_array($onus) ? $onus : [],
            static fn ($onu): bool => is_array($onu) && (int) ($onu['onu_id'] ?? 0) === $onuId));
        if ($slot < 0 || $port < 1 || $onuId < 1 || count($matches) !== 1) {
            throw new RuntimeException('Target ONU tidak ditemukan/ambigu pada snapshot OLT; refresh port terlebih dahulu.');
        }
        $onu = $matches[0];
        if ($expectedSerial !== null && trim($expectedSerial) !== '') {
            $normalize = static fn (string $value): string => strtoupper(preg_replace('/[\s:.\-]/', '', $value) ?? '');
            $actual = $normalize((string) ($onu['serial_number'] ?? $onu['mac'] ?? ''));
            if ($actual === '' || $actual !== $normalize($expectedSerial)) {
                throw new RuntimeException('Serial number snapshot tidak cocok dengan expected_serial.');
            }
        }

        return $onu;
    }

    private function supportedFamily(SnmpOlt $olt, int $slot, int $port): string
    {
        $driver = SmartOltSupport::driverKey($olt, data_get($olt->last_test_result, 'system.sys_descr'), data_get($olt->last_test_result, 'system.sys_object_id'));
        if ($driver === SmartOltSupport::DRIVER_CDATA_GPON && SmartOltSupport::hasCDataV3Cli($olt)) {
            return 'cdata_gpon';
        }
        if ($driver === SmartOltSupport::DRIVER_ZTE && ! SmartOltSupport::isC600($olt)) {
            $epon = ZteEpon::isEponPort($olt, $slot, $port);
            // Even when the EPON feature flag is disabled, never send GPON writes to a known EPON port.
            foreach (data_get($olt->last_test_result, 'ports', []) as $row) {
                if ((int) ($row['slot'] ?? -1) === $slot && (int) ($row['port'] ?? -1) === $port) {
                    $epon = $epon || ($row['pon_type'] ?? '') === 'epon' || str_starts_with(strtolower((string) ($row['name'] ?? '')), 'epon');
                }
            }
            $caps = SmartOltSupport::capabilities($driver, $olt);
            $caps = $epon ? ZteEpon::portCapabilities($caps) : $caps;
            if ($caps['supports_onu_config_write'] ?? false) {
                return 'zte_gpon';
            }
        }
        throw new RuntimeException('VLAN ONT hanya didukung pada ZTE C300/C320 GPON atau C-Data GPON V3; C600/EPON tidak didukung.');
    }

    /** @param array<string,mixed> $config
     * @return array<string,mixed>
     */
    private function zteRead(array $config): array
    {
        return $this->scope('zte_gpon') + [
            'ok' => true,
            'source' => 'live',
            'supported' => true,
            'flags' => ['supports_service_vlan' => true, 'supports_wan_vlan' => true, 'supports_eth_native_vlan' => false,
                'supports_dry_run' => true, 'profile_locked' => filled($config['onu_profile'] ?? null)],
            'primary_vlan' => $config['primary_vlan'] ?? null,
            'service_ports' => $config['service_ports'] ?? [],
            'services' => $config['services'] ?? [],
            'vlan_ports' => $config['vlan_ports'] ?? [],
            'wan_ips' => array_map(static fn (array $wan): array => array_intersect_key($wan, array_flip(['id', 'mode', 'vlan_profile', 'host'])), $config['wan_ips'] ?? []),
        ];
    }

    /** @param array<string,mixed> $data
     * @return array<string,mixed>
     */
    private function cdataRead(array $data): array
    {
        return $this->scope('cdata_gpon') + [
            'ok' => (bool) ($data['ok'] ?? false),
            'source' => 'live',
            'supported' => true,
            'flags' => ['supports_service_vlan' => false, 'supports_wan_vlan' => false, 'supports_eth_native_vlan' => true, 'supports_dry_run' => true],
        ] + array_intersect_key($data, array_flip(['eth_port', 'native_vlan', 'eth_native_vlans', 'provisioned_vlans', 'service_ports', 'warnings']));
    }

    /** @return array<string,mixed> */
    private function scope(string $family): array
    {
        return ['vendor_family' => $family, 'scope' => $family === 'cdata_gpon' ? 'eth_native_vlan' : 'service_vlan',
            'scope_label' => $family === 'cdata_gpon' ? 'ETH Port Native VLAN (not WAN/GEM/service-port)' : 'One existing GPON service VLAN'];
    }

    /** @param array<string,mixed> $onu
     * @return array<string,mixed>
     */
    private function identity(int $slot, int $port, int $onuId, array $onu): array
    {
        return ['slot' => $slot, 'port' => $port, 'onu_id' => $onuId, 'serial_number' => $onu['serial_number'] ?? $onu['mac'] ?? null];
    }

    /** @param array<string,mixed> $config */
    private function primaryVlan(array $config): ?int
    {
        foreach ([...($config['service_ports'] ?? []), ...($config['services'] ?? [])] as $row) {
            if (isset($row['vlan'])) {
                return (int) $row['vlan'];
            }
        }

        return null;
    }

    private function canonical(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }
        $isList = array_is_list($value);
        $value = array_map($this->canonical(...), $value);
        if ($isList) {
            usort($value, static fn ($a, $b): int => strcmp(serialize($a), serialize($b)));
        } else {
            ksort($value);
        }

        return $value;
    }
}
