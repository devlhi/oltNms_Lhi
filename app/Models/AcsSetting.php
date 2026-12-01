<?php

namespace App\Models;

use App\Models\Concerns\Auditable;
use App\Services\Genieacs\GenieacsDeviceSyncService;
use App\Support\SmartOltSupport;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;

/**
 * Endpoint ACS / TR069 yang dipakai fitur "Aktifkan TR069 Massal" (ZTE).
 *
 * Singleton (satu baris). Password disimpan `encrypted` & `$hidden`. Bila baris
 * atau kolomnya kosong, {@see resolved()} jatuh balik ke `config('services.acs')`
 * (env `ACS_URL`/`ACS_USERNAME`/`ACS_PASSWORD`) supaya perilaku lama tetap jalan
 * sebelum admin mengisinya dari halaman Pengaturan.
 *
 * ACS ini milik staf Pusat dan hanya melayani OLT global non-demo
 * ({@see servesOlt()}) — OLT privat partner dan OLT demo tidak pernah menerima
 * URL/password-nya.
 */
class AcsSetting extends Model
{
    use Auditable;

    protected $fillable = [
        'url',
        'username',
        'password',
    ];

    protected $hidden = [
        'password',
    ];

    protected function casts(): array
    {
        return [
            'password' => 'encrypted',
        ];
    }

    public function auditLabel(): string
    {
        return 'Pengaturan ACS / TR069';
    }

    public function auditTitle(): string
    {
        return '';
    }

    /**
     * The singleton settings row (or a fresh unsaved instance if none exists yet).
     */
    public static function instance(): self
    {
        return static::query()->firstOrNew([]);
    }

    /**
     * Apakah ACS di Pengaturan melayani OLT ini: OLT global (tanpa pemilik
     * partner) yang bukan demo. Aturan yang sama dipakai katalog GenieACS
     * ({@see GenieacsDeviceSyncService::isEligibleOlt()}),
     * jadi target CWMP dan katalog NBI tak pernah menyimpang.
     */
    public static function servesOlt(SnmpOlt $olt): bool
    {
        return ! $olt->is_demo && $olt->owner_user_id === null;
    }

    /** Non-secret validation marker; never a password that may reach an OLT. */
    public const PASSWORD_REUSE = '__saved_acs_password__';

    /**
     * Resolve only into local, validated data, never into Request/old input. The saved
     * secret belongs to one exact URL + username pair on an eligible OLT, including
     * global OLTs assigned to partners. Previews need only an inert placeholder.
     *
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    public static function fillPassword(array $data, string $key = 'acs_password', ?SnmpOlt $olt = null, bool $preview = false): array
    {
        $context = static::passwordContext($data, $key);
        $password = data_get($data, $key);
        $isSentinel = is_string($password) && trim($password) === self::PASSWORD_REUSE;

        if (! static::needsPassword($context, $olt)) {
            if ($isSentinel) {
                data_set($data, $key, '');
            }

            return $data;
        }

        if ($isSentinel && ! static::canReusePassword($context, $olt)) {
            throw ValidationException::withMessages([$key => __('flash.acs_password_required')]);
        }

        if ($preview) {
            data_set($data, $key, '********');

            return $data;
        }

        if (is_string($password) && preg_match('/^\*+\z/', trim($password)) === 1) {
            throw ValidationException::withMessages([$key => __('flash.acs_password_required')]);
        }

        if (filled($password) && ! $isSentinel) {
            return $data;
        }

        if (! static::canReusePassword($context, $olt)) {
            throw ValidationException::withMessages([$key => __('flash.acs_password_required')]);
        }

        data_set($data, $key, static::resolved($olt)['password']);

        return $data;
    }

    /** Only a non-secret sentinel may be merged before validation (including nested config). */
    public static function fillRequestPassword(Request $request, string $key = 'acs_password', ?SnmpOlt $olt = null, bool $preview = false): void
    {
        $context = static::passwordContext($request->all(), $key);

        if (filled($request->input($key)) || ! static::needsPassword($context, $olt)
            || ! static::canReusePassword($context, $olt)) {
            return;
        }

        $data = [];
        if (str_contains($key, '.')) {
            $parent = explode('.', $key, 2)[0];
            $data[$parent] = (array) $request->input($parent, []);
        }
        data_set($data, $key, self::PASSWORD_REUSE);
        $request->merge($data);
    }

    /** @param array<string, mixed> $data */
    private static function passwordContext(array $data, string $key): array
    {
        $dot = strrpos($key, '.');

        return $dot === false ? $data : (array) data_get($data, substr($key, 0, $dot), []);
    }

    /** @param array<string, mixed> $data */
    private static function needsPassword(array $data, ?SnmpOlt $olt): bool
    {
        return ($olt !== null && SmartOltSupport::isC600($olt))
            || filter_var($data['tr069_enabled'] ?? $data['tr069'] ?? false, FILTER_VALIDATE_BOOLEAN);
    }

    /** @param array<string, mixed> $data */
    private static function canReusePassword(array $data, ?SnmpOlt $olt): bool
    {
        $settings = static::resolved($olt, preview: true);
        $settingsUrl = trim($settings['url']);
        $settingsUsername = trim($settings['username']);
        $url = is_string($data['acs_url'] ?? null) ? trim($data['acs_url']) : '';
        $username = is_string($data['acs_username'] ?? null) ? $data['acs_username'] : '';

        return $settingsUrl !== '' && $settingsUsername !== '' && $settings['password'] !== ''
            && $url === $settingsUrl
            && $username === $settingsUsername;
    }

    /**
     * Samarkan sandi ACS di teks CLI yang dikirim ke BROWSER (pratinjau, riwayat
     * registrasi, keluaran CLI yang menggemakan perintah, pesan galat). Skrip yang
     * dieksekusi/disimpan tetap utuh — penyamaran hanya di titik keluar.
     *
     * Menempel pada baris ACS/PPPoE, bukan nilai sandi saat ini, supaya sandi lama di riwayat
     * ikut tersamar walau username kosong/berjarak. Spasi ganda sebelum `tag` dipertahankan
     * untuk sandi kosong C600; pembacaan tidak boleh menyeberangi baris CLI.
     */
    public static function maskScript(?string $text): ?string
    {
        if ($text === null || $text === '') {
            return $text;
        }

        return preg_replace_callback(
            '/\b(?:validate[ \t]+basic[ \t]+username|wan-ip[ \t]+\d+[ \t]+mode[ \t]+pppoe)\b[^\r\n]*/i',
            static fn (array $line): string => preg_replace_callback(
                '/(\bpassword)([ \t]++)(\S+)/i',
                static fn (array $token): string => strlen($token[2]) > 1 && $token[3] === 'tag'
                    ? $token[0]
                    : $token[1].$token[2].'********',
                $line[0],
            ) ?? $line[0],
            $text,
        ) ?? $text;
    }

    /**
     * Target ACS (CWMP) efektif: pakai nilai tersimpan bila terisi, jika tidak
     * fallback ke config/env. Defensif terhadap tabel yang belum ada (fresh checkout).
     *
     * Dengan OLT: kosong untuk OLT yang tidak dilayani ACS ini ({@see servesOlt()}).
     * Password yang diisikan server berakhir apa adanya di script CLI (pratinjau,
     * riwayat registrasi) dan di running-config OLT — pada OLT privat partner itu
     * bisa dibaca partner lewat `show running-config`. Tanpa OLT: kosong untuk
     * pengguna login yang bukan staf Pusat; konteks tanpa pengguna (konsol,
     * antrean) memakai ACS ini.
     *
     * @return array{url:string, username:string, password:string}
     */
    public static function resolved(?SnmpOlt $olt = null, bool $preview = false): array
    {
        $empty = ['url' => '', 'username' => '', 'password' => ''];

        if ($olt !== null && ! static::servesOlt($olt)) {
            return $empty;
        }

        if ($olt === null && auth()->check()) {
            $user = auth()->user();

            if (! ($user instanceof User) || ! $user->isCentralStaff()) {
                return $empty;
            }
        }

        try {
            $setting = static::instance();
        } catch (\Throwable) {
            $setting = new self;
        }

        return [
            'url' => filled($setting->url)
                ? (string) $setting->url
                : (string) config('services.acs.url', ''),
            'username' => filled($setting->username)
                ? (string) $setting->username
                : (string) config('services.acs.username', ''),
            'password' => $preview
                ? (filled($setting->getRawOriginal('password')) || filled(config('services.acs.password')) ? '********' : '')
                : (filled($setting->password)
                    ? (string) $setting->password
                    : (string) config('services.acs.password', '')),
        ];
    }
}
