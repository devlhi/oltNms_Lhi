<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\AcsSetting;
use App\Models\SnmpOlt;
use App\Services\CData\CDataGponPortService;
use App\Services\ZteCardUplinkService;
use App\Support\AuditLogger;
use App\Support\CliOutputSanitizer;
use App\Support\SmartOltSupport;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Validation\Rule;

/**
 * Manajemen VLAN tingkat OLT & tag VLAN pada port uplink/EPON lewat REST API v1:
 *
 * - GET  /api/v1/olts/{olt}/vlans                         (api.olts.vlans.index) — C-Data V3
 * - POST /api/v1/olts/{olt}/vlans                         (api.olts.vlans.store) — C-Data V3
 * - POST /api/v1/olts/{olt}/ports/{kind}/{slot}/{port}/vlan (api.olts.port.vlan) — C-Data V3 & ZTE uplink
 *
 * Semua aksi tulis mensyaratkan izin `canWriteOltUplinkConfig` (= `canAccessOltSecrets`),
 * tidak menerima nama interface / perintah mentah dari klien, dan TIDAK pernah auto-save
 * (simpan permanen dilakukan eksplisit via POST /api/v1/olts/{olt}/config/save).
 */
class OltVlanController extends Controller
{
    /** Jenis port uplink ZTE yang diizinkan untuk tag VLAN. */
    private const ZTE_TAGGABLE_KINDS = ['gei', 'xgei'];

    /**
     * GET /api/v1/olts/{olt}/vlans — daftar VLAN OLT live (C-Data V3).
     */
    public function index(Request $request, SnmpOlt $olt, CDataGponPortService $cdataPorts): JsonResponse
    {
        $driver = $this->driver($olt);
        $caps = SmartOltSupport::capabilities($driver, $olt);

        if (! (bool) ($caps['supports_cli_vlan'] ?? false)) {
            $message = $driver === SmartOltSupport::DRIVER_ZTE
                ? 'Daftar VLAN global OLT belum didukung pada driver ZTE; gunakan endpoint tag VLAN port uplink.'
                : 'Daftar VLAN OLT hanya didukung pada OLT C-Data firmware V3.';

            return response()->json([
                'data' => [
                    'ok' => false,
                    'supported' => false,
                    'error' => $message,
                ],
                'message' => $message,
            ], 422);
        }

        if ($olt->cli_transport !== 'telnet') {
            return response()->json([
                'data' => [
                    'ok' => false,
                    'error' => 'Akses CLI VLAN OLT mensyaratkan transport telnet.',
                ],
                'message' => 'Akses CLI VLAN OLT mensyaratkan transport telnet.',
            ], 422);
        }

        try {
            $vlans = $cdataPorts->vlans($olt);

            return response()->json([
                'data' => [
                    'ok' => true,
                    'vendor_family' => $driver === SmartOltSupport::DRIVER_CDATA_EPON ? 'cdata_epon' : 'cdata_gpon',
                    'source' => 'live',
                    'vlans' => $vlans,
                    'taggable_ports' => $this->cdataTaggablePorts($olt),
                    'can_write' => $this->canWriteUplink($request, $olt),
                ],
            ]);
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());

            return response()->json([
                'data' => [
                    'ok' => false,
                    'error' => $error,
                ],
                'message' => $error,
            ], 422);
        }
    }

    /**
     * POST /api/v1/olts/{olt}/vlans — buat VLAN baru (+ opsional tag port) di C-Data V3.
     * Tidak melakukan autosave; kegagalan sebagian port dilaporkan jujur.
     */
    public function store(Request $request, SnmpOlt $olt, CDataGponPortService $cdataPorts): JsonResponse
    {
        $this->authorizeUplinkWrite($request, $olt);

        $driver = $this->driver($olt);
        $caps = SmartOltSupport::capabilities($driver, $olt);

        if (! (bool) ($caps['supports_cli_vlan'] ?? false)) {
            $message = $driver === SmartOltSupport::DRIVER_ZTE
                ? 'Pembuatan VLAN global terpisah belum didukung pada driver ZTE; gunakan endpoint tag VLAN port uplink.'
                : 'Pembuatan VLAN OLT hanya didukung pada OLT C-Data firmware V3.';

            return response()->json([
                'data' => [
                    'ok' => false,
                    'supported' => false,
                    'error' => $message,
                ],
                'message' => $message,
            ], 422);
        }

        if ($olt->cli_transport !== 'telnet') {
            return response()->json([
                'data' => ['ok' => false, 'error' => 'Aksi tulis VLAN OLT mensyaratkan transport telnet.'],
                'message' => 'Aksi tulis VLAN OLT mensyaratkan transport telnet.',
            ], 422);
        }

        $taggablePorts = $this->cdataTaggablePorts($olt);
        $data = $request->validate([
            'vlan_id' => ['required', 'integer', 'between:1,4094'],
            'description' => ['nullable', 'string', 'max:64', 'regex:/^[A-Za-z0-9._-]+$/'],
            'ports' => ['nullable', 'array', 'max:24'],
            'ports.*' => ['string', 'distinct', Rule::in($taggablePorts)],
        ]);

        $vlanId = (int) $data['vlan_id'];
        $description = isset($data['description']) && $data['description'] !== '' ? (string) $data['description'] : null;

        try {
            $created = $cdataPorts->createVlan($olt, $vlanId, $description);
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());
            $this->audit($olt, 'api.olt.vlan_create_failed', [
                'driver' => $driver,
                'vlan_id' => $vlanId,
                'description' => $description,
                'ok' => false,
                'error' => $error,
            ], sprintf('API buat VLAN %d di OLT %s: gagal', $vlanId, $olt->name));

            return response()->json([
                'data' => [
                    'ok' => false,
                    'created' => false,
                    'partial_failure' => false,
                    'vlan_id' => $vlanId,
                    'vlan' => null,
                    'tagged' => [],
                    'failed' => [],
                    'saved' => false,
                    'requires_save' => false,
                    'error' => $error,
                ],
                'message' => $error,
            ], 422);
        }

        $createOk = (bool) ($created['ok'] ?? false);
        $createError = $this->sanitizeError($created['error'] ?? null);

        $this->audit($olt, $createOk ? 'api.olt.vlan_created' : 'api.olt.vlan_create_failed', [
            'driver' => $driver,
            'vlan_id' => $vlanId,
            'description' => $description,
            'ok' => $createOk,
            'error' => $createError,
        ], sprintf('API buat VLAN %d di OLT %s: %s', $vlanId, $olt->name, $createOk ? 'ok' : 'gagal'));

        if (! $createOk) {
            return response()->json([
                'data' => [
                    'ok' => false,
                    'created' => false,
                    'partial_failure' => false,
                    'vlan_id' => $vlanId,
                    'vlan' => null,
                    'tagged' => [],
                    'failed' => [],
                    'saved' => false,
                    'requires_save' => false,
                    'error' => $createError ?? 'Pembuatan VLAN ditolak OLT.',
                ],
            ], 422);
        }

        SnmpOlt::markConfigChanged($olt->id);
        Cache::forget("cdata-gpon:{$olt->id}:vlans");

        $tagged = [];
        $failed = [];
        foreach ($data['ports'] ?? [] as $portName) {
            if (preg_match('/^(ge|xge|epon) 0\/(\d+)\/(\d+)$/', $portName, $m) !== 1) {
                $failed[] = ['port' => $portName, 'error' => 'Format port tidak valid.'];

                continue;
            }

            [$portKind, $portSlot, $portNum] = [$m[1], (int) $m[2], (int) $m[3]];
            try {
                $tagRes = $cdataPorts->tagPortVlan($olt, $portKind, $portSlot, $portNum, $vlanId);
                $tagOk = (bool) ($tagRes['ok'] ?? false);
                $tagError = $this->sanitizeError($tagRes['error'] ?? null);
                $tagAlready = (bool) ($tagRes['already'] ?? false);
            } catch (\Throwable $e) {
                $tagOk = false;
                $tagError = $this->sanitizeError($e->getMessage());
                $tagAlready = false;
                $tagRes = [];
            }

            if (! $tagAlready) {
                $this->audit($olt, $tagOk ? 'api.olt.port_vlan_tagged' : 'api.olt.port_vlan_tag_failed', [
                    'driver' => $driver,
                    'vlan_id' => $vlanId,
                    'interface' => $portName,
                    'ok' => $tagOk,
                    'error' => $tagError,
                ], sprintf('API tag VLAN %d ke %s di OLT %s: %s', $vlanId, $portName, $olt->name, $tagOk ? 'ok' : 'gagal'));
            }

            Cache::forget("cdata-gpon:{$olt->id}:port:{$portKind}:{$portSlot}:{$portNum}");

            if ($tagOk) {
                $tagged[] = [
                    'port' => $portName,
                    'already' => $tagAlready,
                    'tagged_vlans' => $tagRes['tagged'] ?? [],
                ];
            } else {
                $failed[] = [
                    'port' => $portName,
                    'error' => $tagError ?? 'Gagal tag VLAN pada port.',
                ];
            }
        }

        $partialFailure = $failed !== [];
        $overallOk = ! $partialFailure;

        return response()->json([
            'data' => [
                'ok' => $overallOk,
                'created' => true,
                'partial_failure' => $partialFailure,
                'vlan_id' => $vlanId,
                'vlan' => $created['vlan'] ?? null,
                'tagged' => $tagged,
                'failed' => $failed,
                'saved' => false,
                'requires_save' => true,
                'error' => $partialFailure
                    ? 'VLAN berhasil dibuat, tetapi sebagian port gagal di-tag.'
                    : null,
            ],
        ], $overallOk ? 200 : 422);
    }

    /**
     * POST /api/v1/olts/{olt}/ports/{kind}/{slot}/{port}/vlan  {vlan_id}
     * Tambahkan tag VLAN pada satu port uplink/EPON (C-Data V3 & ZTE uplink) tanpa auto-save.
     */
    public function tagPort(
        Request $request,
        SnmpOlt $olt,
        string $kind,
        int $slot,
        int $port,
        CDataGponPortService $cdataPorts,
        ZteCardUplinkService $zteUplink,
    ): JsonResponse {
        $this->authorizeUplinkWrite($request, $olt);

        $data = $request->validate([
            'vlan_id' => ['required', 'integer', 'between:1,4094'],
            // Tolak nama interface mentah dari klien; port selalu di-resolve dari {kind}/{slot}/{port} + snapshot/live.
            'interface' => ['prohibited'],
        ]);

        $vlanId = (int) $data['vlan_id'];
        $kind = strtolower(trim($kind));
        $driver = $this->driver($olt);

        if ($driver === SmartOltSupport::DRIVER_ZTE) {
            return $this->tagZteUplink($olt, $kind, $slot, $port, $vlanId, $zteUplink);
        }

        $caps = SmartOltSupport::capabilities($driver, $olt);
        if ((bool) ($caps['supports_cli_vlan'] ?? false)) {
            return $this->tagCDataPort($olt, $driver, $kind, $slot, $port, $vlanId, $cdataPorts);
        }

        return response()->json([
            'data' => [
                'ok' => false,
                'supported' => false,
                'error' => 'Tag VLAN port hanya didukung pada OLT ZTE uplink dan C-Data firmware V3.',
            ],
            'message' => 'Tag VLAN port hanya didukung pada OLT ZTE uplink dan C-Data firmware V3.',
        ], 422);
    }

    private function tagCDataPort(
        SnmpOlt $olt,
        string $driver,
        string $kind,
        int $slot,
        int $port,
        int $vlanId,
        CDataGponPortService $cdataPorts,
    ): JsonResponse {
        if (! in_array($kind, CDataGponPortService::TAGGABLE_KINDS, true)) {
            return response()->json([
                'data' => [
                    'ok' => false,
                    'error' => "Jenis port \"{$kind}\" tidak diizinkan untuk tag VLAN C-Data (diizinkan: ge, xge, epon).",
                ],
                'message' => "Jenis port \"{$kind}\" tidak diizinkan untuk tag VLAN C-Data (diizinkan: ge, xge, epon).",
            ], 422);
        }

        if ($olt->cli_transport !== 'telnet') {
            return response()->json([
                'data' => ['ok' => false, 'error' => 'Aksi tulis VLAN port mensyaratkan transport telnet.'],
                'message' => 'Aksi tulis VLAN port mensyaratkan transport telnet.',
            ], 422);
        }

        if ($slot < 0 || $port < 1) {
            return response()->json([
                'data' => ['ok' => false, 'error' => 'Koordinat slot/port tidak valid.'],
                'message' => 'Koordinat slot/port tidak valid.',
            ], 422);
        }

        $canonicalName = sprintf('%s 0/%d/%d', $kind, $slot, $port);
        $snapshotPorts = $this->cdataTaggablePorts($olt);

        // Verifikasi keberadaan port dari snapshot panel; bila snapshot panel belum ada, verifikasi live via portDetail.
        if ($snapshotPorts !== []) {
            if (! in_array($canonicalName, $snapshotPorts, true)) {
                return response()->json([
                    'data' => [
                        'ok' => false,
                        'interface' => $canonicalName,
                        'error' => "Port {$canonicalName} tidak ditemukan pada snapshot OLT.",
                    ],
                    'message' => "Port {$canonicalName} tidak ditemukan pada snapshot OLT.",
                ], 422);
            }
        } else {
            try {
                $detail = $cdataPorts->portDetail($olt, $kind, $slot, $port);
                if (strtolower((string) ($detail['name'] ?? '')) !== $canonicalName) {
                    return response()->json([
                        'data' => ['ok' => false, 'interface' => $canonicalName, 'error' => "Port {$canonicalName} tidak terverifikasi di OLT."],
                        'message' => "Port {$canonicalName} tidak terverifikasi di OLT.",
                    ], 422);
                }
            } catch (\Throwable $e) {
                $error = $this->sanitizeError($e->getMessage());

                return response()->json([
                    'data' => ['ok' => false, 'interface' => $canonicalName, 'error' => "Verifikasi port {$canonicalName} gagal: {$error}"],
                    'message' => "Verifikasi port {$canonicalName} gagal: {$error}",
                ], 422);
            }
        }

        try {
            $result = $cdataPorts->tagPortVlan($olt, $kind, $slot, $port, $vlanId);
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());
            $this->audit($olt, 'api.olt.port_vlan_tag_failed', [
                'driver' => $driver,
                'interface' => $canonicalName,
                'vlan_id' => $vlanId,
                'ok' => false,
                'error' => $error,
            ], sprintf('API tag VLAN %d ke %s di OLT %s: gagal', $vlanId, $canonicalName, $olt->name));

            return response()->json([
                'data' => [
                    'ok' => false,
                    'vendor_family' => $driver === SmartOltSupport::DRIVER_CDATA_EPON ? 'cdata_epon' : 'cdata_gpon',
                    'interface' => $canonicalName,
                    'kind' => $kind,
                    'slot' => $slot,
                    'port' => $port,
                    'vlan_id' => $vlanId,
                    'applied' => false,
                    'verified' => false,
                    'status' => 'failed',
                    'saved' => false,
                    'requires_save' => false,
                    'error' => $error,
                ],
                'message' => $error,
            ], 422);
        }

        $ok = (bool) ($result['ok'] ?? false);
        $already = (bool) ($result['already'] ?? false);
        $error = $this->sanitizeError($result['error'] ?? null);
        $applied = $ok && ! $already;

        if ($applied) {
            SnmpOlt::markConfigChanged($olt->id);
        }

        if (! $already) {
            $this->audit($olt, $ok ? 'api.olt.port_vlan_tagged' : 'api.olt.port_vlan_tag_failed', [
                'driver' => $driver,
                'interface' => $canonicalName,
                'vlan_id' => $vlanId,
                'applied' => $applied,
                'verified' => $ok,
                'ok' => $ok,
                'error' => $error,
            ], sprintf('API tag VLAN %d ke %s di OLT %s: %s', $vlanId, $canonicalName, $olt->name, $ok ? 'ok' : 'gagal'));
        }

        Cache::forget("cdata-gpon:{$olt->id}:vlans");
        Cache::forget("cdata-gpon:{$olt->id}:port:{$kind}:{$slot}:{$port}");

        return response()->json([
            'data' => [
                'ok' => $ok,
                'vendor_family' => $driver === SmartOltSupport::DRIVER_CDATA_EPON ? 'cdata_epon' : 'cdata_gpon',
                'interface' => $canonicalName,
                'kind' => $kind,
                'slot' => $slot,
                'port' => $port,
                'vlan_id' => $vlanId,
                'already' => $already,
                'applied' => $applied,
                'verified' => $ok,
                'status' => $ok ? ($already ? 'already_tagged' : 'verified') : 'failed',
                'tagged_vlans' => $result['tagged'] ?? [],
                'saved' => false,
                'requires_save' => $applied,
                'error' => $error,
            ],
        ], $ok ? 200 : 422);
    }

    private function tagZteUplink(
        SnmpOlt $olt,
        string $kind,
        int $slot,
        int $port,
        int $vlanId,
        ZteCardUplinkService $zteUplink,
    ): JsonResponse {
        if (! in_array($kind, self::ZTE_TAGGABLE_KINDS, true)) {
            return response()->json([
                'data' => [
                    'ok' => false,
                    'error' => "Jenis port \"{$kind}\" tidak diizinkan untuk tag VLAN uplink ZTE (diizinkan: gei, xgei).",
                ],
                'message' => "Jenis port \"{$kind}\" tidak diizinkan untuk tag VLAN uplink ZTE (diizinkan: gei, xgei).",
            ], 422);
        }

        if ($olt->cli_transport !== 'telnet') {
            return response()->json([
                'data' => ['ok' => false, 'error' => 'Aksi tulis VLAN uplink ZTE mensyaratkan transport telnet.'],
                'message' => 'Aksi tulis VLAN uplink ZTE mensyaratkan transport telnet.',
            ], 422);
        }

        if ($slot < 1 || $port < 1) {
            return response()->json([
                'data' => ['ok' => false, 'error' => 'Koordinat slot/port uplink ZTE tidak valid.'],
                'message' => 'Koordinat slot/port uplink ZTE tidak valid.',
            ], 422);
        }

        $resolvedInterface = $this->resolveZteUplinkInterface($olt, $kind, $slot, $port, $zteUplink);
        if ($resolvedInterface === null) {
            $message = "Port uplink ZTE {$kind} {$slot}/{$port} tidak ditemukan pada snapshot interface/kartu maupun verifikasi live OLT.";

            return response()->json([
                'data' => [
                    'ok' => false,
                    'kind' => $kind,
                    'slot' => $slot,
                    'port' => $port,
                    'vlan_id' => $vlanId,
                    'error' => $message,
                ],
                'message' => $message,
            ], 422);
        }

        $vendorFamily = SmartOltSupport::isC600($olt) ? 'zte_c600' : 'zte_gpon';

        try {
            $result = $zteUplink->addPortVlan($olt, $resolvedInterface, $vlanId);
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());
            $this->audit($olt, 'api.olt.port_vlan_tag_failed', [
                'driver' => SmartOltSupport::DRIVER_ZTE,
                'interface' => $resolvedInterface,
                'vlan_id' => $vlanId,
                'ok' => false,
                'error' => $error,
            ], sprintf('API tag VLAN %d ke %s di OLT %s: gagal', $vlanId, $resolvedInterface, $olt->name));

            return response()->json([
                'data' => [
                    'ok' => false,
                    'vendor_family' => $vendorFamily,
                    'interface' => $resolvedInterface,
                    'kind' => $kind,
                    'slot' => $slot,
                    'port' => $port,
                    'vlan_id' => $vlanId,
                    'applied' => false,
                    'verified' => false,
                    'status' => 'failed',
                    'tagged_vlans' => null,
                    'saved' => false,
                    'requires_save' => false,
                    'error' => $error,
                ],
                'message' => $error,
            ], 422);
        }

        $ok = (bool) ($result['ok'] ?? false);
        $applied = (bool) ($result['applied'] ?? false);
        $verified = (bool) ($result['verified'] ?? false);
        $status = (string) ($result['status'] ?? ($ok ? 'verified' : 'failed'));
        $error = $this->sanitizeError($result['error'] ?? null);

        if ($applied) {
            SnmpOlt::markConfigChanged($olt->id);
        }

        $this->audit($olt, $ok ? 'api.olt.port_vlan_tagged' : 'api.olt.port_vlan_tag_failed', [
            'driver' => SmartOltSupport::DRIVER_ZTE,
            'interface' => $result['interface'] ?? $resolvedInterface,
            'vlan_id' => $vlanId,
            'applied' => $applied,
            'verified' => $verified,
            'status' => $status,
            'ok' => $ok,
            'error' => $error,
        ], sprintf('API tag VLAN %d ke %s di OLT %s: %s', $vlanId, $resolvedInterface, $olt->name, $status));

        return response()->json([
            'data' => [
                'ok' => $ok,
                'vendor_family' => $vendorFamily,
                'interface' => $result['interface'] ?? $resolvedInterface,
                'kind' => $kind,
                'slot' => $slot,
                'port' => $port,
                'vlan_id' => $vlanId,
                'applied' => $applied,
                'verified' => $verified,
                'status' => $status,
                'tagged_vlans' => $result['tagged_vlans'] ?? null,
                'saved' => false,
                'requires_save' => $applied,
                'error' => $error,
            ],
        ], $ok ? 200 : 422);
    }

    /**
     * Resolve nama interface uplink ZTE dari snapshot tersimpan (`SmartOltInterfaceStatus`),
     * kartu tersimpan (`SmartOltCardStatus`), atau verifikasi live (`refreshUplinkInterface`).
     * Tidak pernah menerima string interface mentah dari klien.
     */
    private function resolveZteUplinkInterface(
        SnmpOlt $olt,
        string $kind,
        int $slot,
        int $port,
        ZteCardUplinkService $zteUplink,
    ): ?string {
        $matchesKind = static fn (string $iface): bool => preg_match('/^'.preg_quote($kind, '/').'[_-]\d+\/\d+\/\d+$/i', $iface) === 1;

        foreach ($zteUplink->getStoredUplinkInterfaces($olt) as $row) {
            $iface = (string) ($row['interface'] ?? '');
            if ((int) ($row['slot'] ?? 0) === $slot
                && (int) ($row['port'] ?? 0) === $port
                && $matchesKind($iface)) {
                return $iface;
            }
        }

        $cards = $zteUplink->getCardStatus($olt);
        if ($cards !== []) {
            foreach ($zteUplink->discoverUplinkInterfaces($cards) as $row) {
                $iface = (string) ($row['interface'] ?? '');
                if ((int) ($row['slot'] ?? 0) === $slot
                    && (int) ($row['port'] ?? 0) === $port
                    && $matchesKind($iface)) {
                    return $iface;
                }
            }
        }

        // Bila tidak ada di snapshot, verifikasi live menggunakan nama kanonik berbasis kind+slot+port.
        $candidate = SmartOltSupport::isC600($olt)
            ? sprintf('%s-1/%d/%d', $kind, $slot, $port)
            : sprintf('%s_1/%d/%d', $kind, $slot, $port);

        try {
            $refreshed = $zteUplink->refreshUplinkInterface($olt, $candidate);
            $iface = (string) ($refreshed['interface'] ?? '');

            return $matchesKind($iface) ? $iface : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Port C-Data yang boleh di-tag (GE/XGE/EPON) dari panel snapshot hasil scan.
     *
     * @return list<string>
     */
    private function cdataTaggablePorts(SnmpOlt $olt): array
    {
        $order = ['xge' => 0, 'ge' => 1, 'epon' => 2];
        $ports = [];
        foreach (data_get($olt->last_test_result, 'panel.groups', []) as $group) {
            foreach ($group['ports'] ?? [] as $p) {
                $name = strtolower(trim((string) ($p['name'] ?? '')));
                if (preg_match('/^(ge|xge|epon) 0\/(\d+)\/(\d+)$/', $name, $m) === 1) {
                    $ports[$name] = [$order[$m[1]], (int) $m[2], (int) $m[3]];
                }
            }
        }

        uasort($ports, static fn (array $a, array $b): int => $a <=> $b);

        return array_keys($ports);
    }

    private function driver(SnmpOlt $olt): string
    {
        return SmartOltSupport::driverKey(
            $olt,
            data_get($olt->last_test_result, 'system.sys_descr'),
            data_get($olt->last_test_result, 'system.sys_object_id'),
        );
    }

    private function canWriteUplink(Request $request, SnmpOlt $olt): bool
    {
        $user = $request->user();

        return (bool) ($user?->canWriteOltUplinkConfig($olt) && $user->canAccessOltSecrets($olt));
    }

    private function authorizeUplinkWrite(Request $request, SnmpOlt $olt): void
    {
        abort_unless($this->canWriteUplink($request, $olt), 403, __('olt.uplink_write_forbidden'));
    }

    private function sanitizeError(?string $error): ?string
    {
        if ($error === null || $error === '') {
            return null;
        }

        return AcsSetting::maskScript(CliOutputSanitizer::clean($error));
    }

    /**
     * @param  array<string, mixed>  $properties
     */
    private function audit(SnmpOlt $olt, string $event, array $properties, string $description): void
    {
        AuditLogger::log($event, $olt, ['subject_title' => $olt->name] + $properties, $description);
    }
}
