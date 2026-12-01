<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\AcsSetting;
use App\Models\SnmpOlt;
use App\Services\OnuVlanService;
use App\Support\AuditLogger;
use App\Support\CliOutputSanitizer;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Baca & ubah VLAN per-ONT lewat REST API v1.
 *
 * - GET  /api/v1/olts/{olt}/onus/{slot}/{port}/{onuId}/vlan  (api.olts.onu.vlan.show)
 * - POST /api/v1/olts/{olt}/onus/{slot}/{port}/{onuId}/vlan  (api.olts.onu.vlan.update)
 *
 * ZTE C300/C320 GPON mengubah service VLAN sempit (service_port_id / wan_id);
 * C-Data GPON V3 hanya mengubah native VLAN port ETH (eth_port, default 1).
 * Baseline selalu dibaca dari OLT server-side (parameter `baseline`/`config` dari klien ditolak).
 */
class OnuVlanController extends Controller
{
    public function __construct(private readonly OnuVlanService $service) {}

    /**
     * GET /api/v1/olts/{olt}/onus/{slot}/{port}/{onuId}/vlan
     */
    public function show(Request $request, SnmpOlt $olt, int $slot, int $port, int $onuId): JsonResponse
    {
        $data = $request->validate([
            'eth_port' => ['nullable', 'integer', 'between:1,8'],
            'expected_serial' => ['nullable', 'string', 'max:64'],
        ]);

        $ethPort = isset($data['eth_port']) ? (int) $data['eth_port'] : 1;
        $expectedSerial = isset($data['expected_serial']) ? trim((string) $data['expected_serial']) : null;

        try {
            $result = $this->service->read($olt, $slot, $port, $onuId, $ethPort, $expectedSerial);
            $ok = (bool) ($result['ok'] ?? false);

            return response()->json(['data' => $result], $ok ? 200 : 422);
        } catch (\Throwable $e) {
            return response()->json([
                'data' => [
                    'ok' => false,
                    'supported' => false,
                    'error' => $this->sanitizeError($e->getMessage()),
                ],
                'message' => $this->sanitizeError($e->getMessage()),
            ], 422);
        }
    }

    /**
     * POST /api/v1/olts/{olt}/onus/{slot}/{port}/{onuId}/vlan
     */
    public function update(Request $request, SnmpOlt $olt, int $slot, int $port, int $onuId): JsonResponse
    {
        $data = $request->validate([
            'vlan_id' => ['required', 'integer', 'between:1,4094'],
            'service_port_id' => ['nullable', 'integer', 'min:1'],
            'wan_id' => ['nullable', 'integer', 'min:1'],
            'vlan_profile' => ['nullable', 'string', 'max:120', 'regex:/^[A-Za-z0-9._-]+$/'],
            'eth_port' => ['nullable', 'integer', 'between:1,8'],
            'dry_run' => ['nullable', 'boolean'],
            'expected_serial' => ['nullable', 'string', 'max:64'],
            // Baseline wajib dibaca dari OLT server-side — tolak baseline/config dari klien.
            'baseline' => ['prohibited'],
            'config' => ['prohibited'],
        ]);

        $options = [
            'vlan_id' => (int) $data['vlan_id'],
            'service_port_id' => isset($data['service_port_id']) ? (int) $data['service_port_id'] : null,
            'wan_id' => isset($data['wan_id']) ? (int) $data['wan_id'] : null,
            'vlan_profile' => isset($data['vlan_profile']) ? trim((string) $data['vlan_profile']) : null,
            'eth_port' => isset($data['eth_port']) ? (int) $data['eth_port'] : null,
            'dry_run' => (bool) ($data['dry_run'] ?? false),
            'expected_serial' => isset($data['expected_serial']) ? trim((string) $data['expected_serial']) : null,
        ];

        try {
            $result = $this->service->update($olt, $slot, $port, $onuId, $options);
            $ok = (bool) ($result['ok'] ?? false);
            $applied = (bool) ($result['applied'] ?? false);
            $verified = (bool) ($result['verified'] ?? false);
            $status = (string) ($result['status'] ?? ($ok ? 'verified' : 'failed'));

            if ($applied) {
                SnmpOlt::markConfigChanged($olt->id);
            }

            if (! $options['dry_run']) {
                AuditLogger::log(
                    $ok ? 'api.onu.vlan_updated' : 'api.onu.vlan_update_failed',
                    $olt,
                    [
                        'subject_title' => $olt->name,
                        'slot' => $slot,
                        'port' => $port,
                        'onu_id' => $onuId,
                        'vendor_family' => $result['vendor_family'] ?? null,
                        'scope' => $result['scope'] ?? null,
                        'vlan_id' => $options['vlan_id'],
                        'service_port_id' => $options['service_port_id'],
                        'wan_id' => $options['wan_id'],
                        'eth_port' => $result['eth_port'] ?? $options['eth_port'],
                        'applied' => $applied,
                        'verified' => $verified,
                        'status' => $status,
                        'ok' => $ok,
                        'error' => $this->sanitizeError($result['error'] ?? null),
                    ],
                    sprintf(
                        'API ubah VLAN ONU %d/%d:%d → VLAN %d di OLT %s: %s',
                        $slot,
                        $port,
                        $onuId,
                        $options['vlan_id'],
                        $olt->name,
                        $status,
                    ),
                );
            }

            return response()->json(['data' => $result], $ok ? 200 : 422);
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());

            if (! $options['dry_run']) {
                AuditLogger::log(
                    'api.onu.vlan_update_failed',
                    $olt,
                    [
                        'subject_title' => $olt->name,
                        'slot' => $slot,
                        'port' => $port,
                        'onu_id' => $onuId,
                        'vlan_id' => $options['vlan_id'],
                        'applied' => false,
                        'verified' => false,
                        'status' => 'failed',
                        'ok' => false,
                        'error' => $error,
                    ],
                    sprintf('API ubah VLAN ONU %d/%d:%d → VLAN %d di OLT %s: gagal', $slot, $port, $onuId, $options['vlan_id'], $olt->name),
                );
            }

            return response()->json([
                'data' => [
                    'ok' => false,
                    'dry_run' => $options['dry_run'],
                    'applied' => false,
                    'verified' => false,
                    'status' => 'failed',
                    'error' => $error,
                ],
                'message' => $error,
            ], 422);
        }
    }

    private function sanitizeError(?string $error): ?string
    {
        if ($error === null || $error === '') {
            return null;
        }

        return AcsSetting::maskScript(CliOutputSanitizer::clean($error));
    }
}
