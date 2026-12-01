<?php

namespace App\Http\Controllers;

use App\Models\AcsSetting;
use App\Models\AlarmEvent;
use App\Models\AlarmSetting;
use App\Models\FcmDeviceToken;
use App\Models\FcmSetting;
use App\Models\GeneralSetting;
use App\Models\GenieacsCredential;
use App\Models\SnmpOlt;
use App\Models\TelegramSetting;
use App\Models\User;
use App\Services\Fcm\FcmAlarmNotifier;
use App\Services\Telegram\TelegramNotifier;
use App\Services\Telegram\TelegramWebhookManager;
use App\Support\ApiAbilities;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\Response;
use Laravel\Sanctum\PersonalAccessToken;

class SettingsController extends Controller
{
    private const API_DEFAULT_PRESET = 'goradius';

    private const API_CUSTOM_PRESET = 'custom';

    private const API_MAX_EXPIRES_DAYS = 3650;

    public function edit(Request $request): Response
    {
        $setting = TelegramSetting::instance();
        $general = GeneralSetting::instance();
        $acs = AcsSetting::instance();
        $fcm = FcmSetting::instance();
        $alarm = AlarmSetting::instance();

        return Inertia::render('Settings/Index', [
            'api' => [
                // API aktif hanya bila rute benar-benar terdaftar (saklar di routes/api.php).
                'enabled' => Route::has('api.public.status'),
                'base_url' => url('/api/v1'),
                'public_status_url' => url('/api/v1/public/status'),
                // Token plain-text hanya tampil sekali (flash setelah dibuat).
                'new_token' => $request->session()->get('apiToken'),
                'tokens' => $this->apiTokensPayload($request),
                // Pilihan izin & cakupan OLT untuk form "Buat API Key".
                'permissions' => $this->apiPermissionOptions(),
                'presets' => $this->apiPresetOptions(),
                'default_preset' => self::API_DEFAULT_PRESET,
                'olts' => $this->apiOltOptions(),
                'max_expires_days' => self::API_MAX_EXPIRES_DAYS,
            ],
            'general' => [
                'app_name' => $general->app_name ?? GeneralSetting::DEFAULT_NAME,
                'app_version' => $general->app_version ?? GeneralSetting::DEFAULT_VERSION,
                'logo_url' => $general->logoUrl(),
            ],
            'acs' => [
                'url' => $acs->url ?? '',
                'username' => $acs->username ?? '',
                'password_set' => filled($acs->password),
                'default_url' => (string) config('services.acs.url', ''),
                'default_username' => (string) config('services.acs.username', ''),
            ],
            // NBI GenieACS (7557) — peran berbeda dari `acs` di atas, yang menyimpan
            // URL CWMP (7547) untuk ditanam ke ONU. Password tidak pernah dikirim
            // ke browser; form hanya tahu `password_set`.
            'genieacs' => $this->genieacsPayload(),
            'appInfo' => $this->appInfoPayload(),
            'mobileApk' => $this->mobileApkPayload(),
            // Kebijakan alarm TERPUSAT (tab Alarm) — dipakai bersama kanal Telegram & push mobile.
            'alarm' => [
                'confirm_before_notify' => (bool) $alarm->confirm_before_notify,
                'min_severity' => $alarm->min_severity ?? AlarmEvent::SEVERITY_WARNING,
                'notify_on_raise' => (bool) $alarm->notify_on_raise,
                'notify_on_clear' => (bool) $alarm->notify_on_clear,
                'notify_types' => $alarm->notifyTypes(),
                'suppress_child_alarms' => (bool) $alarm->suppress_child_alarms,
                'group_odp_alarms' => (bool) $alarm->group_odp_alarms,
            ],
            'telegram' => [
                'enabled' => (bool) $setting->enabled,
                'bot_token_set' => filled($setting->bot_token),
                'chat_id' => $setting->chat_id,
                'commands_enabled' => (bool) $setting->commands_enabled,
                'webhook_set' => filled($setting->webhook_secret),
                'last_sent_at' => $setting->last_sent_at?->toIso8601String(),
                'last_error' => $setting->last_error,
            ],
            'fcm' => [
                // Kredensial Firebase terpasang di server (kapabilitas teknis).
                'credentials_ready' => app(FcmAlarmNotifier::class)->enabled(),
                'enabled' => (bool) $fcm->enabled,
                'device_count' => FcmDeviceToken::query()->count(),
                'last_sent_at' => $fcm->last_sent_at?->toIso8601String(),
                'last_error' => $fcm->last_error,
            ],
            // Semua perangkat mobile lintas user (halaman ini admin-only): token
            // login Sanctum (nama perangkat) + registrasi push FCM, dengan cabut paksa.
            'mobileDevices' => $this->mobileDevicesPayload(),
            'severityOptions' => [
                ['value' => AlarmEvent::SEVERITY_WARNING, 'label' => 'Warning (semua alarm)'],
                ['value' => AlarmEvent::SEVERITY_MINOR, 'label' => 'Minor ke atas'],
                ['value' => AlarmEvent::SEVERITY_MAJOR, 'label' => 'Major ke atas'],
                ['value' => AlarmEvent::SEVERITY_CRITICAL, 'label' => 'Hanya Critical'],
            ],
            'alarmTypeOptions' => collect(AlarmEvent::TYPE_LABELS)
                ->map(fn (string $label, string $value) => ['value' => $value, 'label' => $label])
                ->values(),
        ]);
    }

    /**
     * Terbitkan API key (Sanctum) milik user yang sedang login, dengan izin & cakupan OLT
     * EKSPLISIT. Tidak ada default wildcard: key baru wajib memilih OLT tertentu atau
     * mencentang "semua OLT" secara sadar. Plain-text token hanya dikirim balik sekali via
     * flash dan tidak pernah dicatat.
     */
    public function createApiToken(Request $request): RedirectResponse
    {
        // API dimatikan di server → token tak ada gunanya; tolak agar tak menumpuk token nganggur.
        if (! Route::has('api.public.status')) {
            return back()->with('error', __('flash.api_disabled'));
        }

        $presets = $this->apiPresets();
        $grantable = $this->grantablePermissions();
        // OLT yang benar-benar terlihat oleh user ini (global scope Partner/Demo tetap berlaku).
        $visibleOltIds = $this->visibleOltIds();

        $validated = $request->validate([
            'name' => ['required', 'string', 'max:60'],
            'preset' => ['required', 'string', Rule::in([...array_keys($presets), self::API_CUSTOM_PRESET])],
            'permissions' => ['exclude_unless:preset,'.self::API_CUSTOM_PRESET, 'required', 'array', 'min:1'],
            'permissions.*' => ['exclude_unless:preset,'.self::API_CUSTOM_PRESET, 'string', 'distinct', Rule::in($grantable)],
            // Wajib dikirim eksplisit (true/false) — field absen TIDAK pernah berarti "semua OLT".
            'all_olts' => ['required', 'boolean'],
            'olt_ids' => ['array', 'max:1000'],
            'olt_ids.*' => ['integer', 'distinct', Rule::in($visibleOltIds)],
            'expires_days' => ['nullable', 'integer', 'between:1,'.self::API_MAX_EXPIRES_DAYS],
        ]);

        $allOlts = $request->boolean('all_olts');
        $oltIds = array_values(array_map('intval', $validated['olt_ids'] ?? []));
        $preset = $validated['preset'];

        if ($allOlts && $oltIds !== []) {
            throw ValidationException::withMessages([
                'olt_ids' => 'Clear selected OLTs when granting access to all OLTs.',
            ]);
        }

        if (! $allOlts && $oltIds === []) {
            throw ValidationException::withMessages([
                'olt_ids' => 'Select at least one OLT or explicitly enable access to all OLTs.',
            ]);
        }

        $permissions = $preset === self::API_CUSTOM_PRESET
            ? array_values(array_unique($validated['permissions']))
            : array_values($presets[$preset]);

        // Wildcard (akses penuh) hanya lewat preset "full" + centang semua OLT secara eksplisit.
        if (in_array('*', $permissions, true) && ! $allOlts) {
            throw ValidationException::withMessages([
                'all_olts' => 'Full access requires explicitly enabling access to all OLTs.',
            ]);
        }

        $expiresAt = isset($validated['expires_days'])
            ? now()->addDays((int) $validated['expires_days'])
            : null;

        $token = $request->user()->createToken(
            $validated['name'],
            ApiAbilities::forToken($permissions, $oltIds, $allOlts),
            $expiresAt,
        );

        return back()
            ->with('apiToken', $token->plainTextToken)
            ->with('success', __('flash.token_created'));
    }

    /**
     * Cabut satu token API milik user yang sedang login.
     */
    public function revokeApiToken(Request $request, int $token): RedirectResponse
    {
        $request->user()->tokens()->whereKey($token)->delete();

        return back()->with('success', __('flash.token_revoked'));
    }

    /**
     * Cabut paksa token login perangkat milik user MANA PUN (admin, dari tab
     * Notifikasi Mobile). Berbeda dari {@see revokeApiToken} yang scoped ke
     * token milik sendiri.
     */
    public function revokeMobileToken(int $token): RedirectResponse
    {
        PersonalAccessToken::query()->whereKey($token)->delete();

        return back()->with('success', __('flash.device_token_revoked'));
    }

    /**
     * Hapus satu registrasi push FCM (perangkat berhenti menerima notifikasi).
     */
    public function deleteFcmDevice(FcmDeviceToken $device): RedirectResponse
    {
        $device->delete();

        return back()->with('success', __('flash.fcm_device_deleted'));
    }

    /**
     * Semua perangkat mobile lintas user untuk panel admin di tab Notifikasi
     * Mobile: token login Sanctum (bernama perangkat, dibuat saat login app)
     * dan registrasi push FCM. Keduanya tabel terpisah — token = akses API,
     * FCM = penerima push; tidak bisa dipetakan 1:1.
     *
     * @return array{tokens: array<int, array<string, mixed>>, fcm: array<int, array<string, mixed>>}
     */
    private function mobileDevicesPayload(): array
    {
        if (! Schema::hasTable('personal_access_tokens')) {
            return ['tokens' => [], 'fcm' => []];
        }

        $tokens = PersonalAccessToken::query()
            ->where('tokenable_type', User::class)
            ->orderByDesc('last_used_at')
            ->get(['id', 'tokenable_id', 'name', 'last_used_at', 'created_at']);
        $fcm = FcmDeviceToken::query()->latest()->get();

        $users = User::query()
            ->whereIn('id', $tokens->pluck('tokenable_id')->merge($fcm->pluck('user_id'))->unique())
            ->get(['id', 'name', 'role'])
            ->keyBy('id');

        return [
            'tokens' => $tokens->map(fn (PersonalAccessToken $t) => [
                'id' => $t->id,
                'device' => $t->name,
                'user' => $users->get($t->tokenable_id)?->name ?? '—',
                'role' => $users->get($t->tokenable_id)?->role?->value,
                'last_used_at' => $t->last_used_at?->toIso8601String(),
                'created_at' => $t->created_at?->toIso8601String(),
            ])->values()->all(),
            'fcm' => $fcm->map(fn (FcmDeviceToken $d) => [
                'id' => $d->id,
                'device' => $d->device_name,
                'platform' => $d->platform,
                'user' => $users->get($d->user_id)?->name ?? '—',
                'last_seen_at' => $d->last_seen_at?->toIso8601String(),
                'created_at' => $d->created_at?->toIso8601String(),
            ])->values()->all(),
        ];
    }

    /**
     * Daftar token API milik user (tanpa nilai token; itu tak pernah disimpan plain).
     *
     * @return array<int, array<string, mixed>>
     */
    private function apiTokensPayload(Request $request): array
    {
        // Hindari 500 bila tabel token belum dimigrasikan di server.
        if (! Schema::hasTable('personal_access_tokens')) {
            return [];
        }

        $tokens = $request->user()->tokens()
            ->latest()
            ->get(['id', 'name', 'abilities', 'expires_at', 'last_used_at', 'created_at']);

        $describedById = [];
        $referencedOltIds = [];
        foreach ($tokens as $token) {
            $described = ApiAbilities::describeToken($token);
            $describedById[$token->id] = $described;
            foreach ($described['olt_ids'] ?? [] as $oltId) {
                $referencedOltIds[] = (int) $oltId;
            }
        }

        // Nama OLT hanya dari OLT yang terlihat oleh user (global scope tetap aktif).
        $oltNames = [];
        if ($referencedOltIds !== [] && Schema::hasTable('snmp_olts')) {
            $oltNames = SnmpOlt::query()
                ->whereIn('id', array_values(array_unique($referencedOltIds)))
                ->pluck('name', 'id')
                ->all();
        }

        return $tokens->map(function (PersonalAccessToken $token) use ($describedById, $oltNames): array {
            $described = $describedById[$token->id];
            $oltIds = array_values(array_map('intval', $described['olt_ids'] ?? []));

            return [
                'id' => $token->id,
                'name' => $token->name,
                'abilities' => array_values($described['abilities'] ?? []),
                'is_wildcard' => ApiAbilities::isWildcard($token),
                'olt_scope_mode' => (string) ($described['olt_scope_mode'] ?? 'none'),
                'olt_ids' => $oltIds,
                'olts' => array_map(
                    fn (int $id): array => ['id' => $id, 'name' => $oltNames[$id] ?? null],
                    $oltIds,
                ),
                'expires_at' => $token->expires_at?->toIso8601String(),
                'is_expired' => $token->expires_at !== null && $token->expires_at->isPast(),
                'last_used_at' => $token->last_used_at?->toIso8601String(),
                'created_at' => $token->created_at?->toIso8601String(),
            ];
        })->values()->all();
    }

    /**
     * Daftar izin bernama yang dapat dipilih secara eksplisit (selalu mengecualikan `*`).
     *
     * @return list<string>
     */
    private function grantablePermissions(): array
    {
        return array_values(array_filter(
            ApiAbilities::permissions(),
            fn (mixed $ability): bool => is_string($ability) && $ability !== '' && $ability !== '*',
        ));
    }

    /**
     * @return list<string>
     */
    private function apiPermissionOptions(): array
    {
        return $this->grantablePermissions();
    }

    /**
     * @return array<string, list<string>>
     */
    private function apiPresets(): array
    {
        $normalized = [];
        foreach (ApiAbilities::presets() as $key => $abilities) {
            if (! is_string($key) || ! is_array($abilities)) {
                continue;
            }
            $normalized[$key] = array_values(array_filter($abilities, 'is_string'));
        }

        return $normalized;
    }

    /**
     * @return array<string, list<string>>
     */
    private function apiPresetOptions(): array
    {
        return $this->apiPresets();
    }

    /**
     * OLT yang boleh dipilih sebagai cakupan token oleh user yang sedang login.
     *
     * @return array<int, array{id: int, name: string, ip: string, vendor: ?string}>
     */
    private function apiOltOptions(): array
    {
        if (! Schema::hasTable('snmp_olts')) {
            return [];
        }

        return SnmpOlt::query()
            ->orderBy('name')
            ->get(['id', 'name', 'ip', 'vendor'])
            ->map(fn (SnmpOlt $olt): array => [
                'id' => (int) $olt->id,
                'name' => (string) $olt->name,
                'ip' => (string) $olt->ip,
                'vendor' => $olt->vendor,
            ])
            ->values()
            ->all();
    }

    /**
     * @return list<int>
     */
    private function visibleOltIds(): array
    {
        if (! Schema::hasTable('snmp_olts')) {
            return [];
        }

        return SnmpOlt::query()
            ->pluck('id')
            ->map(fn ($id): int => (int) $id)
            ->values()
            ->all();
    }

    public function updateGeneral(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'app_name' => ['required', 'string', 'max:60'],
            'app_version' => ['required', 'string', 'max:30'],
            // SVG ditolak: bisa memuat script (XSS tersimpan).
            'logo' => ['nullable', 'image', 'mimes:png,jpg,jpeg,webp', 'max:1024'],
            'remove_logo' => ['boolean'],
        ]);

        $setting = GeneralSetting::instance();

        $setting->fill([
            'app_name' => $validated['app_name'],
            'app_version' => $validated['app_version'],
        ]);

        // Replace the logo when a new file is uploaded, or clear it on request.
        if ($request->hasFile('logo')) {
            if (filled($setting->logo_path)) {
                Storage::disk('public')->delete($setting->logo_path);
            }
            $setting->logo_path = $request->file('logo')->store('branding', 'public');
        } elseif ($validated['remove_logo'] ?? false) {
            if (filled($setting->logo_path)) {
                Storage::disk('public')->delete($setting->logo_path);
            }
            $setting->logo_path = null;
        }

        $setting->save();

        return back()->with('success', __('flash.general_saved'));
    }

    /**
     * Simpan kebijakan alarm TERPUSAT (tab Alarm) — satu-satunya tempat mengatur perilaku alarm.
     * Berlaku untuk semua OLT & SEMUA kanal (Telegram bot global + push mobile), efektif pada
     * poll berikutnya tanpa restart:
     *  - `confirm_before_notify` true = konfirmasi 2 poll dulu (anti-flap, default), false = realtime.
     *  - `min_severity` / `notify_on_raise` / `notify_on_clear` / `notify_types` = filter penerusan.
     *  - `suppress_child_alarms` = port PON / ODP down menahan notifikasi alarm ONU di bawahnya.
     *  - `group_odp_alarms` = beberapa ONU 1 ODP down dirangkum jadi satu pesan.
     */
    public function updateAlarm(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'confirm_before_notify' => ['boolean'],
            'min_severity' => ['required', Rule::in(array_keys(AlarmEvent::SEVERITY_RANK))],
            'notify_on_raise' => ['boolean'],
            'notify_on_clear' => ['boolean'],
            'notify_types' => ['array'],
            'notify_types.*' => [Rule::in(AlarmEvent::types())],
            'suppress_child_alarms' => ['boolean'],
            'group_odp_alarms' => ['boolean'],
        ]);

        $setting = AlarmSetting::instance();

        $setting->fill([
            'confirm_before_notify' => (bool) ($validated['confirm_before_notify'] ?? false),
            'min_severity' => $validated['min_severity'],
            'notify_on_raise' => (bool) ($validated['notify_on_raise'] ?? false),
            'notify_on_clear' => (bool) ($validated['notify_on_clear'] ?? false),
            'suppress_child_alarms' => (bool) ($validated['suppress_child_alarms'] ?? false),
            'group_odp_alarms' => (bool) ($validated['group_odp_alarms'] ?? false),
        ]);

        // Filter per-jenis hanya disentuh bila form benar-benar mengirimnya. Field absen =
        // pertahankan yang ada (null = semua jenis); array eksplisit disimpan ternormalisasi.
        if ($request->has('notify_types')) {
            $setting->notify_types = array_values(
                array_intersect(AlarmEvent::types(), $validated['notify_types'] ?? [])
            );
        }

        $setting->save();

        return back()->with('success', __('flash.alarm_saved'));
    }

    /**
     * Simpan endpoint ACS / TR069 (dipakai fitur "Aktifkan TR069 Massal").
     * Password kosong = pertahankan yang lama.
     */
    public function updateAcs(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'url' => ['required', 'string', 'max:255', 'url'],
            'username' => ['required', 'string', 'max:100'],
            'password' => ['nullable', 'string', 'max:255'],
        ]);

        $setting = AcsSetting::instance();
        $setting->url = $validated['url'];
        $setting->username = $validated['username'];

        // Field password kosong berarti "pertahankan password lama".
        if (filled($validated['password'] ?? null)) {
            $setting->password = $validated['password'];
        }

        $setting->save();

        return back()->with('success', __('flash.acs_saved'));
    }

    /**
     * Ringkasan pengaturan NBI GenieACS untuk halaman Pengaturan.
     *
     * Password TIDAK pernah ikut; form hanya tahu `password_set`.
     * Defensif terhadap tabel yang belum dimigrasi (fresh checkout).
     *
     * @return array<string, mixed>
     */
    private function genieacsPayload(): array
    {
        try {
            $setting = GenieacsCredential::instance();
        } catch (\Throwable) {
            $setting = new GenieacsCredential;
        }

        return [
            'host' => (string) ($setting->host ?? ''),
            'port' => (int) ($setting->port ?: 7557),
            'username' => (string) ($setting->username ?? ''),
            'password_set' => filled($setting->password),
            'role' => (string) ($setting->role ?? ''),
            'is_connected' => (bool) $setting->is_connected,
            'last_test_at' => $setting->last_test_at?->toIso8601String(),
            'last_test_error' => (string) ($setting->last_test_error ?? ''),
        ];
    }

    public function updateGenieacs(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'host' => ['required', 'string', 'max:255'],
            'port' => ['required', 'integer', 'between:1,65535'],
            'username' => ['nullable', 'string', 'max:100'],
            'password' => ['nullable', 'string', 'max:255'],
        ]);

        $setting = GenieacsCredential::instance();
        $setting->host = trim($validated['host']);
        $setting->port = (int) $validated['port'];
        $setting->username = filled($validated['username'] ?? null) ? $validated['username'] : null;

        // Field password kosong berarti "pertahankan password lama".
        if (filled($validated['password'] ?? null)) {
            $setting->password = $validated['password'];
        }

        // Target berpindah → status koneksi lama tidak lagi menggambarkan apa pun.
        if ($setting->exists && $setting->isDirty(['host', 'port', 'username'])) {
            $setting->is_connected = false;
            $setting->last_test_at = null;
            $setting->last_test_error = null;
        }

        $setting->save();

        return back()->with('success', __('flash.genieacs_saved'));
    }

    /**
     * Uji koneksi ke NBI memakai pengaturan TERSIMPAN (sama seperti uji AI &
     * Telegram): simpan dulu, baru uji. Hasilnya dicatat di baris pengaturan
     * supaya UI bisa menampilkan status terakhir tanpa memanggil ACS lagi.
     */
    public function testGenieacs(): RedirectResponse
    {
        $setting = GenieacsCredential::instance();

        if (blank($setting->host)) {
            return back()->with('error', __('flash.genieacs_not_configured'));
        }

        $ok = false;
        $role = null;
        $error = null;

        try {
            $client = GenieacsCredential::client();
            $ok = $client?->testConnection() ?? false;

            if ($ok) {
                $role = $client?->getUserRole();
            }
        } catch (\Throwable $e) {
            $ok = false;
            $error = $e->getMessage();
        }

        $setting->is_connected = $ok;
        $setting->last_test_at = now();
        $setting->last_test_error = $ok
            ? null
            : Str::limit((string) ($error ?: __('flash.genieacs_unreachable')), 500);

        if ($ok && filled($role)) {
            $setting->role = $role;
        }

        $setting->save();

        if ($ok) {
            return back()->with('success', __('flash.genieacs_test_ok'));
        }

        return back()->with('error', __('flash.genieacs_test_failed').($setting->last_test_error ?? ''));
    }

    /**
     * Simpan KONEKSI bot Telegram global (token, chat id, saklar, command/webhook).
     * Filter alarm (severity/jenis/raise-clear) TIDAK diatur di sini lagi — terpusat di
     * {@see self::updateAlarm()} (Settings → tab Alarm).
     */
    public function updateTelegram(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'enabled' => ['boolean'],
            'bot_token' => ['nullable', 'string', 'max:255'],
            'chat_id' => ['nullable', 'string', 'max:255'],
            'commands_enabled' => ['boolean'],
        ]);

        $setting = TelegramSetting::instance();

        $setting->fill([
            'enabled' => (bool) ($validated['enabled'] ?? false),
            'chat_id' => $validated['chat_id'] ?? null,
            'commands_enabled' => (bool) ($validated['commands_enabled'] ?? false),
        ]);

        // Empty token field means "keep the existing token".
        if (filled($validated['bot_token'] ?? null)) {
            $setting->bot_token = $validated['bot_token'];
        }

        $setting->save();

        return back()->with('success', __('flash.telegram_saved'));
    }

    public function testTelegram(TelegramNotifier $notifier): RedirectResponse
    {
        $result = $notifier->sendTest();

        if ($result['ok']) {
            return back()->with('success', __('flash.telegram_test_sent'));
        }

        return back()->with('error', __('flash.telegram_test_failed').($result['error'] ?? 'unknown error'));
    }

    public function registerWebhook(TelegramWebhookManager $manager): RedirectResponse
    {
        $result = $manager->register();

        if ($result['ok']) {
            return back()->with('success', __('flash.webhook_registered'));
        }

        return back()->with('error', __('flash.webhook_register_failed').$result['message']);
    }

    public function deleteWebhook(TelegramWebhookManager $manager): RedirectResponse
    {
        $result = $manager->delete();

        if ($result['ok']) {
            return back()->with('success', __('flash.webhook_deleted'));
        }

        return back()->with('error', __('flash.webhook_delete_failed').$result['message']);
    }

    /**
     * Simpan SAKLAR push notifikasi mobile (FCM). Filter alarmnya terpusat di tab Alarm
     * ({@see self::updateAlarm()}), jadi di sini tinggal on/off kanalnya.
     */
    public function updateFcm(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'enabled' => ['boolean'],
        ]);

        $setting = FcmSetting::instance();
        $setting->enabled = (bool) ($validated['enabled'] ?? false);
        $setting->save();

        return back()->with('success', __('flash.fcm_saved'));
    }

    /**
     * Kirim notifikasi manual dari web ke semua aplikasi mobile terdaftar.
     */
    public function sendFcmManual(Request $request, FcmAlarmNotifier $notifier): RedirectResponse
    {
        $validated = $request->validate([
            'title' => ['required', 'string', 'max:120'],
            'body' => ['required', 'string', 'max:500'],
        ]);

        if (! $notifier->enabled()) {
            return back()->with('error', __('flash.fcm_not_configured'));
        }

        $res = $notifier->broadcast($validated['title'], $validated['body']);

        if ($res['ok']) {
            return back()->with('success', __('flash.fcm_sent', ['n' => $res['sent']]));
        }

        $reason = match ($res['reason'] ?? null) {
            'no_tokens' => __('flash.fcm_no_devices'),
            default => __('flash.fcm_send_failed').($res['error'] ?? __('flash.unknown')),
        };

        return back()->with('error', $reason);
    }

    /**
     * Read-only application & tech-stack information for the General tab.
     *
     * @return array{description:string, owner:string, stack:array<int,array{label:string, value:string}>}
     */
    private function appInfoPayload(): array
    {
        return [
            'description' => __('common.app_description'),
            'owner' => 'PT BERKAH MEDIA KUSUMA VISION (BMKV)',
            'stack' => [
                ['label' => 'Backend', 'value' => 'Laravel '.app()->version()],
                ['label' => 'PHP', 'value' => PHP_VERSION],
                ['label' => 'Frontend', 'value' => 'Vue 3 + Inertia.js'],
                ['label' => 'Styling', 'value' => 'Tailwind CSS'],
                ['label' => 'Database', 'value' => 'PostgreSQL'],
                ['label' => 'Cache & Queue', 'value' => 'Redis'],
                ['label' => 'SNMP Poller', 'value' => 'Go Engine'],
                ['label' => 'Server', 'value' => php_uname('s').' '.php_uname('r')],
            ],
        ];
    }

    /**
     * Info APK Android terbaru untuk tombol unduh di Settings.
     * File "latest" disalin oleh bin/build-apk.sh ke public/downloads/kusumavision-nms.apk.
     */
    private function mobileApkPayload(): array
    {
        $path = public_path('downloads/kusumavision-nms.apk');
        $exists = is_file($path);

        return [
            'available' => $exists,
            // ?v=mtime = cache-buster: tiap build baru menghasilkan URL (cache key)
            // baru sehingga CDN/proxy (Cloudflare) tidak menyajikan APK versi lama.
            'url' => $exists ? url('/downloads/kusumavision-nms.apk').'?v='.(int) filemtime($path) : null,
            'version' => $this->mobileAppVersion(),
            'size' => $exists ? $this->humanFilesize((int) filesize($path)) : null,
            'updated_at' => $exists
                ? Carbon::createFromTimestamp((int) filemtime($path))->toIso8601String()
                : null,
        ];
    }

    /** Baca "version:" dari mobile/pubspec.yaml (mis. 1.1.4+8) bila repo mobile tersedia. */
    private function mobileAppVersion(): ?string
    {
        $pubspec = base_path('mobile/pubspec.yaml');
        if (! is_file($pubspec)) {
            return null;
        }

        $contents = @file_get_contents($pubspec);
        if ($contents !== false && preg_match('/^version:\s*(.+)$/m', $contents, $m)) {
            return trim($m[1]);
        }

        return null;
    }

    private function humanFilesize(int $bytes): string
    {
        $units = ['B', 'KB', 'MB', 'GB'];
        $size = (float) $bytes;
        $i = 0;
        while ($size >= 1024 && $i < count($units) - 1) {
            $size /= 1024;
            $i++;
        }

        return round($size, $i === 0 ? 0 : 1).' '.$units[$i];
    }
}
