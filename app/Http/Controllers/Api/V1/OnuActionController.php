<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\AcsSetting;
use App\Models\SnmpOlt;
use App\Services\CData\CDataCliWriteService;
use App\Services\Hioso\HiosoCliWriteService;
use App\Services\Hioso\HiosoEponSnmpService;
use App\Services\Hsgq\HsgqWebService;
use App\Services\SmartOltSnmpServiceResolver;
use App\Services\Snmp\OltSnmpClient;
use App\Services\Zte\Epon\ZteEponInventoryService;
use App\Services\Zte\UnconfiguredOnuDiscovery;
use App\Services\ZteCliProvisioningExecutor;
use App\Services\ZteRemoteOnuService;
use App\Support\AuditLogger;
use App\Support\CliOutputSanitizer;
use App\Support\SmartOltSupport;
use App\Support\ZteEpon;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;

/**
 * Aksi tulis ONU & kontrol OLT lewat REST API v1: reboot, rename, enable/disable state,
 * delete, config save (bercabang per-family ZTE / C-Data / HiOSO / HSGQ), plus refresh
 * live snapshot per-port dan discovery unconfigured (ZTE-only).
 *
 * Rute-rute ini di-gate role (admin|operator|partner) + BlockDemoWrites di routes/api.php.
 * Aksi telnet/SNMP berjalan sinkron (sama seperti web) — klien memakai timeout longgar.
 */
class OnuActionController extends Controller
{
    /**
     * POST /api/v1/olts/{olt}/onus/{slot}/{port}/{onuId}/reboot
     */
    public function reboot(SnmpOlt $olt, int $slot, int $port, int $onuId, ZteRemoteOnuService $remote, CDataCliWriteService $cdata, HiosoCliWriteService $hioso, HsgqWebService $hsgq): JsonResponse
    {
        $this->assertPortCapability($olt, $slot, $port, 'supports_reboot');

        try {
            if ($this->isHsgq($olt)) {
                $result = $hsgq->reboot($olt, $slot, $port, $onuId);
            } elseif ($this->isHioso($olt)) {
                $result = $hioso->reboot($olt, $port, $onuId);
            } elseif ($this->isCdata($olt)) {
                $result = $cdata->reboot($olt, $this->ifaceKeyword($olt), $slot, $port, $onuId);
            } else {
                $result = $remote->reboot($olt, $slot, $port, $onuId);
            }

            $ok = (bool) ($result['ok'] ?? false);
            $error = $this->sanitizeError($result['error'] ?? null);

            $this->audit($olt, $ok ? 'api.onu.rebooted' : 'api.onu.reboot_failed', [
                'slot' => $slot,
                'port' => $port,
                'onu_id' => $onuId,
                'driver' => $this->driver($olt),
                'ok' => $ok,
                'error' => $error,
            ], sprintf('API reboot ONU %d/%d:%d di OLT %s: %s', $slot, $port, $onuId, $olt->name, $ok ? 'ok' : 'gagal'));

            return response()->json([
                'data' => [
                    'ok' => $ok,
                    'message' => $ok
                        ? __('common.onu_reboot_sent')
                        : __('common.onu_reboot_warn'),
                    'error' => $error,
                ],
            ], $ok ? 200 : 422);
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());
            $this->audit($olt, 'api.onu.reboot_failed', [
                'slot' => $slot,
                'port' => $port,
                'onu_id' => $onuId,
                'driver' => $this->driver($olt),
                'ok' => false,
                'error' => $error,
            ], sprintf('API reboot ONU %d/%d:%d di OLT %s: gagal', $slot, $port, $onuId, $olt->name));

            return response()->json(['message' => __('flash.onu_reboot_failed').$error], 422);
        }
    }

    /**
     * POST /api/v1/olts/{olt}/onus/{slot}/{port}/{onuId}/name  {name?, description?, if_index?}
     */
    public function rename(Request $request, SnmpOlt $olt, int $slot, int $port, int $onuId, ZteRemoteOnuService $remote, CDataCliWriteService $cdata, HiosoCliWriteService $hioso, HiosoEponSnmpService $hiosoSnmp, HsgqWebService $hsgq): JsonResponse
    {
        $this->assertPortCapability($olt, $slot, $port, 'supports_onu_info_write');

        $isCdata = $this->isCdata($olt);
        $maxLength = $isCdata ? 128 : 191;

        // Periksa payload JSON mentah sebelum TrimStrings sempat membuang CR/LF/TAB di tepi string.
        $this->rejectRawControlChars($request, ['name', 'description'], $isCdata);

        $textRules = [
            'nullable',
            'string',
            "max:{$maxLength}",
            function (string $attribute, mixed $value, \Closure $fail) use ($isCdata): void {
                if (! is_string($value) || $value === '') {
                    return;
                }
                if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
                    $fail("Field {$attribute} tidak boleh mengandung karakter kontrol atau baris baru.");

                    return;
                }
                if ($isCdata && str_contains($value, '"')) {
                    $fail("Field {$attribute} tidak boleh mengandung tanda kutip ganda pada OLT C-Data.");
                }
            },
        ];

        $data = $request->validate([
            'name' => $textRules,
            'description' => $textRules,
            'if_index' => ['nullable', 'integer', 'min:1'],
        ]);

        $rawName = $data['name'] ?? null;
        $rawDescription = $data['description'] ?? null;

        if ($rawName !== null && $rawName !== '' && trim($rawName) === '') {
            throw ValidationException::withMessages(['name' => 'Nama ONU tidak boleh hanya berisi spasi.']);
        }
        if ($rawDescription !== null && $rawDescription !== '' && trim($rawDescription) === '') {
            throw ValidationException::withMessages(['description' => 'Deskripsi ONU tidak boleh hanya berisi spasi.']);
        }

        $name = ($rawName !== null && $rawName !== '') ? trim($rawName) : null;
        $description = ($rawDescription !== null && $rawDescription !== '') ? trim($rawDescription) : null;

        if ($name === null && $description === null) {
            return response()->json(['message' => __('flash.onu_info_required')], 422);
        }

        $providedIfIndex = array_key_exists('if_index', $data) && $data['if_index'] !== null
            ? (int) $data['if_index']
            : null;

        try {
            if ($this->isHsgq($olt)) {
                // HSGQ: nama wajib (web OLT), deskripsi opsional — null = pertahankan yang di OLT.
                if ($name === null) {
                    return response()->json(['message' => __('hsgq.onu_name_required')], 422);
                }

                $result = $hsgq->rename($olt, $slot, $port, $onuId, $name, $description);
                if (! ($result['ok'] ?? false)) {
                    $error = $this->sanitizeError($result['error'] ?? null);
                    $this->audit($olt, 'api.onu.rename_failed', [
                        'slot' => $slot,
                        'port' => $port,
                        'onu_id' => $onuId,
                        'driver' => $this->driver($olt),
                        'ok' => false,
                        'error' => $error,
                    ], sprintf('API rename ONU %d/%d:%d di OLT %s: gagal', $slot, $port, $onuId, $olt->name));

                    return response()->json(['message' => __('flash.onu_info_failed').($error ?? '')], 422);
                }

                $name = (string) $result['name'];
                $description = (string) $result['description'];
            } elseif ($this->isHioso($olt) || $isCdata) {
                // Non-ZTE hanya punya satu field nama; `description` khusus ZTE (paritas web).
                if ($name === null) {
                    return response()->json(['message' => __('common.onu_name_only')], 422);
                }

                // HiOSO HA7302 (`description_mode='snmp'`): rename via SNMP SET, bukan CLI.
                if ($this->isHioso($olt)) {
                    $result = $this->descriptionMode($olt) === 'snmp'
                        ? $hiosoSnmp->setOnuName($olt, $port, $onuId, $name)
                        : $hioso->setName($olt, $port, $onuId, $name);
                } else {
                    $result = $cdata->setDescription($olt, $this->ifaceKeyword($olt), $slot, $port, $onuId, $name);
                }

                if (! ($result['ok'] ?? false)) {
                    $error = $this->sanitizeError($result['error'] ?? null);
                    $this->audit($olt, 'api.onu.rename_failed', [
                        'slot' => $slot,
                        'port' => $port,
                        'onu_id' => $onuId,
                        'driver' => $this->driver($olt),
                        'ok' => false,
                        'error' => $error,
                    ], sprintf('API rename ONU %d/%d:%d di OLT %s: gagal', $slot, $port, $onuId, $olt->name));

                    return response()->json(['message' => __('flash.onu_info_failed').($error ?? '')], 422);
                }

                // Cache non-ZTE memakai name sekaligus sebagai description (paritas web).
                $description = $name;
            } elseif (ZteEpon::isEponPort($olt, $slot, $port)) {
                // ONU EPON ZTE: nama+deskripsi satu baris `property description` (paritas web).
                $cached = $this->cachedOnu($olt, $slot, $port, $onuId);
                $result = $remote->setEponInfo(
                    $olt,
                    $slot,
                    $port,
                    $onuId,
                    $name ?? (string) ($cached['name'] ?? ''),
                    $description ?? (string) ($cached['description'] ?? ''),
                );
                if (! ($result['ok'] ?? false)) {
                    $error = $this->sanitizeError($result['error'] ?? null);
                    $this->audit($olt, 'api.onu.rename_failed', [
                        'slot' => $slot,
                        'port' => $port,
                        'onu_id' => $onuId,
                        'driver' => $this->driver($olt),
                        'ok' => false,
                        'error' => $error,
                    ], sprintf('API rename ONU %d/%d:%d di OLT %s: gagal', $slot, $port, $onuId, $olt->name));

                    return response()->json(['message' => __('flash.onu_info_failed').($error ?? '')], 422);
                }
            } else {
                $ifIndex = $this->resolveOnuIfIndex($olt, $slot, $port, $onuId, $providedIfIndex);
                $remote->setInfo($olt, $ifIndex, $onuId, $name, $description);
            }

            $this->mutateCachedOnu($olt, $slot, $port, $onuId, function (array $onu) use ($name, $description) {
                if ($name !== null) {
                    $onu['name'] = $name;
                }
                if ($description !== null) {
                    $onu['description'] = $description;
                }

                return $onu;
            });

            $this->audit($olt, 'api.onu.renamed', [
                'slot' => $slot,
                'port' => $port,
                'onu_id' => $onuId,
                'driver' => $this->driver($olt),
                'name_updated' => $name !== null,
                'description_updated' => $description !== null,
                'verification_source' => 'cache_only',
                'ok' => true,
            ], sprintf('API rename ONU %d/%d:%d di OLT %s: ok', $slot, $port, $onuId, $olt->name));

            return response()->json([
                'data' => [
                    'ok' => true,
                    'message' => __('common.onu_info_updated'),
                    'name' => $name,
                    'description' => $description,
                    'verified' => false,
                    'verification_source' => 'cache_only',
                    'cache_updated' => true,
                ],
            ]);
        } catch (ValidationException $e) {
            throw $e;
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());
            $this->audit($olt, 'api.onu.rename_failed', [
                'slot' => $slot,
                'port' => $port,
                'onu_id' => $onuId,
                'driver' => $this->driver($olt),
                'ok' => false,
                'error' => $error,
            ], sprintf('API rename ONU %d/%d:%d di OLT %s: gagal', $slot, $port, $onuId, $olt->name));

            return response()->json(['message' => __('flash.onu_info_failed').$error], 422);
        }
    }

    /**
     * POST /api/v1/olts/{olt}/onus/{slot}/{port}/{onuId}/state  {active, if_index?, expected_serial?}
     * Aktifkan / nonaktifkan satu ONU tanpa menghapus registrasi.
     */
    public function state(Request $request, SnmpOlt $olt, int $slot, int $port, int $onuId, ZteRemoteOnuService $remote, CDataCliWriteService $cdata, HiosoCliWriteService $hioso): JsonResponse
    {
        $this->assertPortCapability($olt, $slot, $port, 'supports_onu_toggle');

        $data = $request->validate([
            'active' => ['required', 'boolean'],
            'if_index' => ['nullable', 'integer', 'min:1'],
            'expected_serial' => ['nullable', 'string', 'max:64'],
        ]);

        $active = (bool) $data['active'];
        $providedIfIndex = array_key_exists('if_index', $data) && $data['if_index'] !== null
            ? (int) $data['if_index']
            : null;
        $expectedSerial = trim((string) ($data['expected_serial'] ?? ''));

        if ($expectedSerial !== '') {
            $this->assertExpectedSerial($olt, $slot, $port, $onuId, $expectedSerial);
        }

        $isZte = $this->driver($olt) === SmartOltSupport::DRIVER_ZTE;

        try {
            if ($this->isHioso($olt)) {
                $result = $hioso->setState($olt, $port, $onuId, $active);
                $ok = (bool) ($result['ok'] ?? false);
                $error = $this->sanitizeError($result['error'] ?? null);
            } elseif ($this->isCdata($olt)) {
                $result = $cdata->setState($olt, $this->ifaceKeyword($olt), $slot, $port, $onuId, $active);
                $ok = (bool) ($result['ok'] ?? false);
                $error = $this->sanitizeError($result['error'] ?? null);
            } else {
                $ifIndex = $this->resolveOnuIfIndex($olt, $slot, $port, $onuId, $providedIfIndex);
                $ok = $remote->setActiveState($olt, $ifIndex, $onuId, $active);
                $error = $ok ? null : __('flash.onu_state_warn');
            }

            $adminState = null;
            if ($ok) {
                $adminState = $isZte
                    ? ($active ? 'active' : 'disabled')
                    : ($active ? 'enable' : 'disable');

                $this->mutateCachedOnu($olt, $slot, $port, $onuId, function (array $onu) use ($active, $isZte, $adminState) {
                    if ($isZte) {
                        $onu['admin_state_code'] = $active ? 1 : 2;
                    }
                    $onu['admin_state'] = $adminState;

                    return $onu;
                });
            }

            $this->audit($olt, $ok ? 'api.onu.state_changed' : 'api.onu.state_failed', [
                'slot' => $slot,
                'port' => $port,
                'onu_id' => $onuId,
                'driver' => $this->driver($olt),
                'active' => $active,
                'verification_source' => $ok ? 'cache_only' : null,
                'ok' => $ok,
                'error' => $error,
            ], sprintf('API set state ONU %d/%d:%d (%s) di OLT %s: %s', $slot, $port, $onuId, $active ? 'enable' : 'disable', $olt->name, $ok ? 'ok' : 'gagal'));

            return response()->json([
                'data' => [
                    'ok' => $ok,
                    'active' => $active,
                    'admin_state' => $adminState,
                    'verified' => false,
                    'verification_source' => $ok ? 'cache_only' : null,
                    'cache_updated' => $ok,
                    'message' => $ok
                        ? ($active ? __('flash.onu_enabled') : __('flash.onu_disabled'))
                        : __('flash.onu_state_warn').($error ?? ''),
                    'error' => $error,
                ],
            ], $ok ? 200 : 422);
        } catch (ValidationException $e) {
            throw $e;
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());
            $this->audit($olt, 'api.onu.state_failed', [
                'slot' => $slot,
                'port' => $port,
                'onu_id' => $onuId,
                'driver' => $this->driver($olt),
                'active' => $active,
                'ok' => false,
                'error' => $error,
            ], sprintf('API set state ONU %d/%d:%d di OLT %s: gagal', $slot, $port, $onuId, $olt->name));

            return response()->json(['message' => __('flash.onu_state_failed').$error], 422);
        }
    }

    /**
     * POST /api/v1/olts/{olt}/config/save — simpan running-config ke memori OLT secara eksplisit.
     */
    public function saveConfig(
        SnmpOlt $olt,
        ZteCliProvisioningExecutor $zteExecutor,
        CDataCliWriteService $cdata,
        HiosoCliWriteService $hioso,
        HsgqWebService $hsgq,
    ): JsonResponse {
        $this->assertCapability($olt, 'supports_config_save');

        try {
            $startedAt = now();

            if ($this->isHsgq($olt)) {
                $result = $hsgq->saveConfig($olt);
            } elseif ($this->isHioso($olt)) {
                $result = $hioso->saveConfig($olt);
            } elseif ($this->isCdata($olt)) {
                $result = $cdata->saveConfig($olt);
            } else {
                $result = $zteExecutor->saveConfig($olt);
            }

            $ok = (bool) ($result['ok'] ?? false);
            $error = $this->sanitizeError($result['error'] ?? null);

            if ($ok) {
                SnmpOlt::markConfigSaved($olt->id, $startedAt);
            }

            $this->audit($olt, $ok ? 'api.olt.config_saved' : 'api.olt.config_save_failed', [
                'driver' => $this->driver($olt),
                'ok' => $ok,
                'saved' => $ok,
                'error' => $error,
            ], sprintf('API save config OLT %s: %s', $olt->name, $ok ? 'ok' : 'gagal'));

            return response()->json([
                'data' => [
                    'ok' => $ok,
                    'saved' => $ok,
                    'saved_at' => $ok ? $startedAt->toIso8601String() : null,
                    'message' => $ok
                        ? __('flash.config_saved', ['name' => $olt->name])
                        : __('flash.config_save_warn').($error ?? ''),
                    'error' => $error,
                ],
            ], $ok ? 200 : 422);
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());
            $this->audit($olt, 'api.olt.config_save_failed', [
                'driver' => $this->driver($olt),
                'ok' => false,
                'saved' => false,
                'error' => $error,
            ], sprintf('API save config OLT %s: gagal', $olt->name));

            return response()->json(['message' => __('flash.config_save_failed').$error], 422);
        }
    }

    /**
     * DELETE /api/v1/olts/{olt}/onus/{slot}/{port}/{onuId} — hapus (deregister)
     * ONU dari OLT via CLI. Destruktif; gated capability `supports_onu_delete`.
     * ZTE `no onu {id}`, C-Data `ont delete`, HiOSO `delete onu {id}` — semua
     * lewat service family masing-masing (sama seperti web).
     */
    public function delete(SnmpOlt $olt, int $slot, int $port, int $onuId, ZteRemoteOnuService $remote, CDataCliWriteService $cdata, HiosoCliWriteService $hioso): JsonResponse
    {
        $this->assertPortCapability($olt, $slot, $port, 'supports_onu_delete');

        try {
            if ($this->isHioso($olt)) {
                $result = $hioso->delete($olt, $port, $onuId);
            } elseif ($this->isCdata($olt)) {
                $result = $cdata->delete($olt, $this->ifaceKeyword($olt), $slot, $port, $onuId);
            } else {
                $result = $remote->delete($olt, $slot, $port, $onuId);
            }

            $ok = (bool) ($result['ok'] ?? false);
            $error = $this->sanitizeError($result['error'] ?? null);

            if ($ok) {
                $this->removeCachedOnu($olt, $slot, $port, $onuId);
            }

            $this->audit($olt, $ok ? 'api.onu.deleted' : 'api.onu.delete_failed', [
                'slot' => $slot,
                'port' => $port,
                'onu_id' => $onuId,
                'driver' => $this->driver($olt),
                'ok' => $ok,
                'error' => $error,
            ], sprintf('API delete ONU %d/%d:%d di OLT %s: %s', $slot, $port, $onuId, $olt->name, $ok ? 'ok' : 'gagal'));

            return response()->json([
                'data' => [
                    'ok' => $ok,
                    'message' => $ok
                        ? __('common.onu_deleted', ['onu' => $onuId])
                        : __('common.onu_delete_warn'),
                    'error' => $error,
                ],
            ], $ok ? 200 : 422);
        } catch (\Throwable $e) {
            $error = $this->sanitizeError($e->getMessage());
            $this->audit($olt, 'api.onu.delete_failed', [
                'slot' => $slot,
                'port' => $port,
                'onu_id' => $onuId,
                'driver' => $this->driver($olt),
                'ok' => false,
                'error' => $error,
            ], sprintf('API delete ONU %d/%d:%d di OLT %s: gagal', $slot, $port, $onuId, $olt->name));

            return response()->json(['message' => __('flash.onu_delete_failed').$error], 422);
        }
    }

    /**
     * POST /api/v1/olts/{olt}/ports/{slot}/{port}/refresh — refresh ONU 1 port secara live.
     */
    public function refreshPort(SnmpOlt $olt, int $slot, int $port, OltSnmpClient $client, SmartOltSnmpServiceResolver $resolver, ZteEponInventoryService $epon): JsonResponse
    {
        if (ZteEpon::isEponPort($olt, $slot, $port)) {
            $result = $epon->refreshPort($olt, $slot, $port, now());
        } elseif (SmartOltSupport::isNonZte($this->driver($olt))) {
            try {
                $onus = $resolver->resolve($olt)->getRegisteredOnusByPort($olt, $slot, $port);
                $result = [
                    'ok' => true,
                    'slot' => $slot,
                    'port' => $port,
                    'onus' => $onus,
                    'count' => count($onus),
                    'error' => null,
                ];
            } catch (\Throwable $e) {
                $result = ['ok' => false, 'slot' => $slot, 'port' => $port, 'onus' => [], 'count' => 0, 'error' => $e->getMessage()];
            }
        } else {
            $result = $client->portOnusSnapshot($olt, $slot, $port);
        }
        $result['refreshed_at'] ??= now()->toIso8601String();

        $snapshot = $olt->last_test_result ?? [];
        data_set($snapshot, "port_onus.{$slot}_{$port}", $result);
        $olt->forceFill(['last_test_result' => $snapshot])->save();

        return response()->json([
            'data' => [
                'ok' => (bool) $result['ok'],
                'count' => $result['count'] ?? 0,
                'error' => $this->sanitizeError($result['error'] ?? null),
                'refreshed_at' => $result['refreshed_at'],
            ],
        ], ($result['ok'] ?? false) ? 200 : 422);
    }

    /**
     * POST /api/v1/olts/{olt}/unconfigured/refresh — discovery ONU autofind live.
     */
    public function refreshUnconfigured(SnmpOlt $olt, UnconfiguredOnuDiscovery $discovery): JsonResponse
    {
        $this->assertNonZteGuard($olt);

        $result = $discovery->refresh($olt);

        return response()->json([
            'data' => [
                'ok' => (bool) $result['ok'],
                'count' => $result['count'] ?? 0,
                'onus' => $result['onus'] ?? [],
                'error' => $this->sanitizeError($result['error'] ?? null),
                'refreshed_at' => $result['refreshed_at'],
            ],
        ], ($result['ok'] ?? false) ? 200 : 422);
    }

    private function driver(SnmpOlt $olt): string
    {
        return SmartOltSupport::driverKey(
            $olt,
            data_get($olt->last_test_result, 'system.sys_descr'),
            data_get($olt->last_test_result, 'system.sys_object_id'),
        );
    }

    private function isCdata(SnmpOlt $olt): bool
    {
        return SmartOltSupport::isCData($this->driver($olt));
    }

    private function isHioso(SnmpOlt $olt): bool
    {
        return SmartOltSupport::isHioso($this->driver($olt));
    }

    private function isHsgq(SnmpOlt $olt): bool
    {
        return SmartOltSupport::isHsgq($this->driver($olt));
    }

    private function descriptionMode(SnmpOlt $olt): string
    {
        return (string) (SmartOltSupport::capabilities($this->driver($olt), $olt)['description_mode'] ?? 'cli_hioso');
    }

    private function ifaceKeyword(SnmpOlt $olt): string
    {
        return $this->driver($olt) === SmartOltSupport::DRIVER_CDATA_EPON ? 'epon' : 'gpon';
    }

    private function assertCapability(SnmpOlt $olt, string $capability): void
    {
        abort_unless(
            (bool) (SmartOltSupport::capabilities($this->driver($olt), $olt)[$capability] ?? false),
            422,
            __('common.action_unsupported_driver'),
        );
    }

    private function assertPortCapability(SnmpOlt $olt, int $slot, int $port, string $capability): void
    {
        $caps = SmartOltSupport::capabilities($this->driver($olt), $olt);
        if (ZteEpon::isEponPort($olt, $slot, $port)) {
            $caps = ZteEpon::portCapabilities($caps);
        }

        abort_unless(
            (bool) ($caps[$capability] ?? false),
            422,
            __('common.action_unsupported_driver'),
        );
    }

    /** Refresh live SNMP (walk) hanya untuk ZTE; family lain punya jalur scanner sendiri. */
    private function assertNonZteGuard(SnmpOlt $olt): void
    {
        abort_if(
            SmartOltSupport::isNonZte($this->driver($olt)),
            422,
            __('common.live_refresh_zte_only'),
        );
    }

    /**
     * Selalu resolve `if_index` dari snapshot OLT server-side. Bila klien mengirim `if_index`
     * positif, nilainya wajib cocok persis dengan hasil resolusi server (mencegah klien
     * mengarahkan SNMP SET ke port/ONU lain).
     */
    private function resolveOnuIfIndex(SnmpOlt $olt, int $slot, int $port, int $onuId, ?int $provided): int
    {
        $resolved = null;

        $onus = data_get($olt->last_test_result ?? [], "port_onus.{$slot}_{$port}.onus", []);
        if (is_array($onus)) {
            foreach ($onus as $onu) {
                if (is_array($onu) && (int) ($onu['onu_id'] ?? 0) === $onuId && ($onu['if_index'] ?? null) !== null) {
                    $resolved = (int) $onu['if_index'];
                    break;
                }
            }
        }

        if ($resolved === null) {
            $ports = data_get($olt->last_test_result ?? [], 'ports', []);
            if (is_array($ports)) {
                foreach ($ports as $p) {
                    if (is_array($p)
                        && (int) ($p['slot'] ?? -1) === $slot
                        && (int) ($p['port'] ?? -1) === $port
                        && ($p['if_index'] ?? null) !== null) {
                        $resolved = (int) $p['if_index'];
                        break;
                    }
                }
            }
        }

        $resolved ??= 0x10000000 | ($slot << 16) | ($port << 8);

        if ($provided !== null && $provided !== $resolved) {
            throw ValidationException::withMessages([
                'if_index' => 'if_index tidak cocok dengan snapshot OLT untuk port/ONU target.',
            ]);
        }

        return $resolved;
    }

    private function assertExpectedSerial(SnmpOlt $olt, int $slot, int $port, int $onuId, string $expectedSerial): void
    {
        $cached = $this->cachedOnu($olt, $slot, $port, $onuId);
        if ($cached === []) {
            throw ValidationException::withMessages([
                'expected_serial' => 'Target ONU tidak ditemukan pada snapshot OLT; verifikasi serial gagal.',
            ]);
        }

        $normalize = static fn (string $v): string => strtoupper(preg_replace('/[^0-9A-Za-z]/', '', $v) ?? '');
        $actual = $normalize((string) ($cached['serial_number'] ?? $cached['mac'] ?? ''));
        $expected = $normalize($expectedSerial);

        if ($actual === '' || $expected === '' || $actual !== $expected) {
            throw ValidationException::withMessages([
                'expected_serial' => 'Serial number ONU pada snapshot tidak cocok dengan expected_serial.',
            ]);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function cachedOnu(SnmpOlt $olt, int $slot, int $port, int $onuId): array
    {
        foreach (data_get($olt->last_test_result ?? [], "port_onus.{$slot}_{$port}.onus", []) as $onu) {
            if (is_array($onu) && (int) ($onu['onu_id'] ?? 0) === $onuId) {
                return $onu;
            }
        }

        return [];
    }

    /**
     * @param  callable(array<string, mixed>): array<string, mixed>  $mutator
     */
    private function mutateCachedOnu(SnmpOlt $olt, int $slot, int $port, int $onuId, callable $mutator): void
    {
        $snapshot = $olt->last_test_result ?? [];
        $path = "port_onus.{$slot}_{$port}.onus";
        $onus = data_get($snapshot, $path);
        if (! is_array($onus)) {
            return;
        }

        foreach ($onus as $index => $onu) {
            if ((int) ($onu['onu_id'] ?? 0) === $onuId) {
                $onus[$index] = $mutator($onu);
            }
        }

        data_set($snapshot, $path, $onus);
        $olt->forceFill(['last_test_result' => $snapshot])->save();
    }

    /**
     * Buang ONU yang dihapus dari snapshot cache port supaya klien langsung
     * melihat hasilnya tanpa refresh SNMP penuh (mirror web removeCachedOnu).
     */
    private function removeCachedOnu(SnmpOlt $olt, int $slot, int $port, int $onuId): void
    {
        $snapshot = $olt->last_test_result ?? [];
        $path = "port_onus.{$slot}_{$port}.onus";
        $onus = data_get($snapshot, $path);

        if (! is_array($onus)) {
            return;
        }

        $onus = array_values(array_filter($onus, fn (array $onu): bool => (int) ($onu['onu_id'] ?? 0) !== $onuId));
        data_set($snapshot, $path, $onus);

        if (data_get($snapshot, "port_onus.{$slot}_{$port}.count") !== null) {
            data_set($snapshot, "port_onus.{$slot}_{$port}.count", count($onus));
        }

        $olt->forceFill(['last_test_result' => $snapshot])->save();
    }

    /**
     * Tolak karakter kontrol pada body JSON mentah sebelum TrimStrings menghapusnya diam-diam.
     *
     * @param  list<string>  $fields
     */
    private function rejectRawControlChars(Request $request, array $fields, bool $rejectQuotes = false): void
    {
        $content = (string) $request->getContent();
        if ($content === '' || ! $request->isJson()) {
            return;
        }

        $decoded = json_decode($content, true);
        if (! is_array($decoded)) {
            return;
        }

        $errors = [];
        foreach ($fields as $field) {
            $value = $decoded[$field] ?? null;
            if (! is_string($value) || $value === '') {
                continue;
            }
            if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
                $errors[$field] = ["Field {$field} tidak boleh mengandung karakter kontrol atau baris baru."];

                continue;
            }
            if ($rejectQuotes && str_contains($value, '"')) {
                $errors[$field] = ["Field {$field} tidak boleh mengandung tanda kutip ganda pada OLT C-Data."];
            }
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }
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
