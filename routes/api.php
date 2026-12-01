<?php

use App\Http\Controllers\Api\V1\AlarmController;
use App\Http\Controllers\Api\V1\AuthController;
use App\Http\Controllers\Api\V1\DeviceController;
use App\Http\Controllers\Api\V1\GenieacsController as ApiGenieacsController;
use App\Http\Controllers\Api\V1\MapController;
use App\Http\Controllers\Api\V1\OdpController;
use App\Http\Controllers\Api\V1\OltController;
use App\Http\Controllers\Api\V1\OltVlanController;
use App\Http\Controllers\Api\V1\OnuActionController;
use App\Http\Controllers\Api\V1\OnuController;
use App\Http\Controllers\Api\V1\OnuRegistrationController;
use App\Http\Controllers\Api\V1\OnuVlanController;
use App\Http\Controllers\Api\V1\PublicStatusController;
use App\Http\Controllers\Api\V1\SearchController;
use App\Http\Controllers\Api\V1\SummaryController;
use App\Http\Controllers\Api\V1\UnconfiguredOnuController;
use App\Http\Controllers\TelnetSessionController;
use App\Http\Middleware\BlockDemoWrites;
use App\Support\ApiAbilities;
use Illuminate\Support\Facades\Route;

/*
|--------------------------------------------------------------------------
| REST API v1 (KusumaVision NMS)
|--------------------------------------------------------------------------
| API monitoring + aksi untuk web aplikasi lain & aplikasi Android (mobile/).
| Autentikasi: Bearer token atau header X-API-Key (Laravel Sanctum). Lihat docs/API.md.
| Semua rute di-prefix `/api` (bootstrap/app.php) + grup `v1` di bawah ini.
|
| SAKLAR ON/OFF — set $apiEnabled=false untuk menutup total permukaan API
| (semua /api* jadi 404). Rute API ikut di-cache bersama rute web: setelah
| mengubah, jalankan `php artisan route:cache` (lalu reload php8.3-fpm).
*/

$apiEnabled = true;

// Di environment testing, rute selalu didaftarkan agar test API tetap berjalan.
if (! $apiEnabled && ! app()->environment('testing')) {
    return;
}

Route::prefix('v1')->group(function () {
    // Publik — tukar kredensial dengan token akses (throttle ketat: anti brute-force).
    Route::post('auth/login', [AuthController::class, 'login'])
        ->middleware('throttle:10,1')
        ->name('api.auth.login');

    // Publik (tanpa token) — status agregat aman untuk di-embed di web lain.
    // Hanya angka, tanpa data pelanggan / IP OLT. CORS aktif untuk `api/*`.
    Route::get('public/status', PublicStatusController::class)
        ->middleware('throttle:api')
        ->name('api.public.status');

    // Terproteksi token (Authorization: Bearer <token> atau X-API-Key: <token>).
    // 120 req/menit per token (fallback user/IP).
    Route::middleware(['auth:sanctum', 'throttle:api'])->group(function () {
        // Identitas & pencabutan diri — sah untuk token penuh maupun token integrasi terbatas.
        Route::get('me', [AuthController::class, 'me'])->name('api.me');
        Route::post('auth/logout', [AuthController::class, 'logout'])->name('api.auth.logout');

        // Rute aplikasi mobile & agregat global — khusus token penuh (`*`); token terbatas
        // fail-closed (403) agar tak ada kebocoran data lintas-OLT / fitur non-integrasi.
        Route::middleware('api.ability:'.ApiAbilities::WILDCARD)->group(function () {
            Route::get('summary', [SummaryController::class, 'index'])->name('api.summary');
            Route::get('search', [SearchController::class, 'index'])->name('api.search');

            // Registrasi/pencabutan token perangkat untuk push FCM (aplikasi Android).
            Route::post('devices', [DeviceController::class, 'store'])->name('api.devices.store');
            Route::delete('devices', [DeviceController::class, 'destroy'])->name('api.devices.destroy');
            Route::post('devices/test', [DeviceController::class, 'test'])->name('api.devices.test');

            // Perangkat yang terhubung ke satu ONU, dibaca dari GenieACS.
            Route::get('olts/{olt}/onus/{slot}/{port}/{onuId}/acs-clients', [ApiGenieacsController::class, 'connectedDevices'])
                ->whereNumber(['slot', 'port', 'onuId'])
                ->name('api.onus.acs-clients');

            Route::get('alarms', [AlarmController::class, 'index'])->name('api.alarms.index');

            // ODP + Peta (baca-saja; ganti warna ODP ada di grup tulis di bawah).
            Route::get('odps', [OdpController::class, 'index'])->name('api.odps.index');
            Route::get('odps/{odp}', [OdpController::class, 'show'])->name('api.odps.show');
            Route::get('odps/{odp}/onus', [OdpController::class, 'onus'])->name('api.odps.onus');
            // Berkas foto ODP (disk privat) — hanya lewat rute ber-token ini.
            Route::get('odps/{odp}/photo', [OdpController::class, 'photo'])->name('api.odps.photo');

            Route::get('map', [MapController::class, 'index'])->name('api.map.index');
        });

        // Inventaris & pembacaan OLT/ONU (ter-scope `PartnerOltScope` ∩ `ApiTokenOltScope`).
        Route::middleware('api.ability:'.ApiAbilities::OLT_READ)->group(function () {
            Route::get('olts', [OltController::class, 'index'])->name('api.olts.index');
            Route::get('olts/{olt}', [OltController::class, 'show'])->name('api.olts.show');

            Route::get('olts/{olt}/ports/{slot}/{port}/onus', [OnuController::class, 'portIndex'])
                ->whereNumber(['slot', 'port'])
                ->name('api.olts.port-onus');
            Route::get('olts/{olt}/onus/{slot}/{port}/{onuId}', [OnuController::class, 'show'])
                ->whereNumber(['slot', 'port', 'onuId'])
                ->name('api.olts.onu.show');
            Route::get('olts/{olt}/onus/{slot}/{port}/{onuId}/vlan', [OnuVlanController::class, 'show'])
                ->whereNumber(['slot', 'port', 'onuId'])
                ->name('api.olts.onu.vlan.show');
            Route::get('olts/{olt}/vlans', [OltVlanController::class, 'index'])
                ->name('api.olts.vlans.index');

            Route::get('olts/{olt}/unconfigured', [UnconfiguredOnuController::class, 'index'])
                ->name('api.olts.unconfigured');
            Route::get('olts/{olt}/register/options', [OnuRegistrationController::class, 'options'])
                ->name('api.olts.register.options');

            Route::get('onus', [OnuController::class, 'index'])->name('api.onus.index');
        });

        // --- Aksi TULIS (admin, operator & partner; demo diblokir).
        //     Partner otomatis dibatasi ke OLT yang di-assign (`PartnerOltScope` ∩ `ApiTokenOltScope` → 404). ---
        Route::middleware(['role:admin,operator,partner', BlockDemoWrites::class])->group(function () {
            // Registrasi ONU memakai izin `onu:vlan` sesuai kesepakatan.
            Route::post('olts/{olt}/register/preview', [OnuRegistrationController::class, 'preview'])
                ->middleware('api.ability:'.ApiAbilities::ONU_VLAN)
                ->name('api.olts.register.preview');
            Route::post('olts/{olt}/register', [OnuRegistrationController::class, 'store'])
                ->middleware(['api.ability:'.ApiAbilities::ONU_VLAN, 'throttle:olt-cli-write', 'olt.config-changed'])
                ->name('api.olts.register');

            Route::post('olts/{olt}/unconfigured/refresh', [OnuActionController::class, 'refreshUnconfigured'])
                ->middleware(['api.ability:'.ApiAbilities::OLT_READ, 'throttle:olt-cli-write'])
                ->name('api.olts.unconfigured.refresh');
            Route::post('olts/{olt}/ports/{slot}/{port}/refresh', [OnuActionController::class, 'refreshPort'])
                ->whereNumber(['slot', 'port'])
                ->middleware(['api.ability:'.ApiAbilities::OLT_READ, 'throttle:olt-cli-write'])
                ->name('api.olts.port.refresh');

            Route::post('olts/{olt}/onus/{slot}/{port}/{onuId}/reboot', [OnuActionController::class, 'reboot'])
                ->whereNumber(['slot', 'port', 'onuId'])
                ->middleware(['api.ability:'.ApiAbilities::ONU_CONTROL, 'throttle:olt-cli-write'])
                ->name('api.olts.onu.reboot');
            Route::post('olts/{olt}/onus/{slot}/{port}/{onuId}/state', [OnuActionController::class, 'state'])
                ->whereNumber(['slot', 'port', 'onuId'])
                ->middleware(['api.ability:'.ApiAbilities::ONU_CONTROL, 'throttle:olt-cli-write', 'olt.config-changed'])
                ->name('api.olts.onu.state');
            Route::post('olts/{olt}/onus/{slot}/{port}/{onuId}/name', [OnuActionController::class, 'rename'])
                ->whereNumber(['slot', 'port', 'onuId'])
                ->middleware(['api.ability:'.ApiAbilities::ONU_RENAME, 'throttle:olt-cli-write', 'olt.config-changed'])
                ->name('api.olts.onu.name');
            Route::post('olts/{olt}/onus/{slot}/{port}/{onuId}/vlan', [OnuVlanController::class, 'update'])
                ->whereNumber(['slot', 'port', 'onuId'])
                ->middleware(['api.ability:'.ApiAbilities::ONU_VLAN, 'throttle:olt-cli-write'])
                ->name('api.olts.onu.vlan.update');
            Route::delete('olts/{olt}/onus/{slot}/{port}/{onuId}', [OnuActionController::class, 'delete'])
                ->whereNumber(['slot', 'port', 'onuId'])
                ->middleware(['api.ability:'.ApiAbilities::ONU_DELETE, 'throttle:olt-cli-write', 'olt.config-changed'])
                ->name('api.olts.onu.delete');

            Route::post('olts/{olt}/vlans', [OltVlanController::class, 'store'])
                ->middleware(['api.ability:'.ApiAbilities::OLT_VLAN, 'throttle:olt-cli-write'])
                ->name('api.olts.vlans.store');
            Route::post('olts/{olt}/ports/{kind}/{slot}/{port}/vlan', [OltVlanController::class, 'tagPort'])
                ->where('kind', '[A-Za-z0-9_-]+')
                ->whereNumber(['slot', 'port'])
                ->middleware(['api.ability:'.ApiAbilities::OLT_VLAN, 'throttle:olt-cli-write'])
                ->name('api.olts.port.vlan');
            Route::post('olts/{olt}/config/save', [OnuActionController::class, 'saveConfig'])
                ->middleware(['api.ability:'.ApiAbilities::OLT_CONFIG_SAVE, 'throttle:olt-cli-write'])
                ->name('api.olts.config.save');
            Route::post('olts/{olt}/telnet/token', [TelnetSessionController::class, 'token'])
                ->middleware(['api.ability:'.ApiAbilities::OLT_TELNET, 'throttle:olt-cli-write'])
                ->name('api.olts.telnet.token');

            // Aksi tulis khusus aplikasi mobile (WiFi GenieACS & ODP) — tetap khusus token `*`.
            Route::middleware('api.ability:'.ApiAbilities::WILDCARD)->group(function () {
                // Ubah SSID & kata sandi WiFi lewat GenieACS (bukan CLI OLT).
                Route::post('olts/{olt}/onus/{slot}/{port}/{onuId}/acs-wifi', [ApiGenieacsController::class, 'updateWifi'])
                    ->whereNumber(['slot', 'port', 'onuId'])
                    ->name('api.onus.acs-wifi');

                // Warna pin & foto dokumentasi ODP — dua-duanya aksi tulis ODP dari aplikasi
                // (tambah/ubah/hapus ODP dan pin ONU tetap web-only).
                Route::post('odps/{odp}/color', [OdpController::class, 'color'])->name('api.odps.color');
                Route::post('odps/{odp}/photo', [OdpController::class, 'storePhoto'])->name('api.odps.photo.store');
                Route::delete('odps/{odp}/photo', [OdpController::class, 'destroyPhoto'])->name('api.odps.photo.destroy');
            });
        });
    });
});
