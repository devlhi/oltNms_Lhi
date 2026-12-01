<?php

namespace App\Console\Commands;

use App\Models\SnmpOlt;
use App\Models\User;
use App\Support\ApiAbilities;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Auth;

/**
 * Menerbitkan API key (personal access token Sanctum) tanpa lewat endpoint login —
 * berguna untuk integrasi server-ke-server (web aplikasi lain / cron / backend).
 *
 * Cakupan OLT WAJIB dipilih eksplisit: --olts=1,2 atau --all-olts. Tanpa itu perintah
 * gagal (tidak pernah default ke wildcard). Izin default = preset read_only.
 *
 * Contoh:
 *   php artisan api:token admin@example.com --olts=3,5
 *   php artisan api:token admin@example.com --preset=goradius --olts=3 --name="GoRadius"
 *   php artisan api:token admin@example.com --permissions=olt:read,onu:rename --all-olts --expires-days=90
 *   php artisan api:token admin@example.com --full --all-olts   (token penuh gaya lama)
 */
class ApiTokenCommand extends Command
{
    protected $signature = 'api:token
        {email : Email user pemilik token}
        {--name=cli-token : Nama/label token}
        {--preset= : Preset izin (goradius, read_only, full); default read_only}
        {--permissions= : Daftar izin eksplisit dipisah koma (menggantikan --preset)}
        {--olts= : ID OLT yang boleh diakses, dipisah koma}
        {--all-olts : Izinkan akses ke SEMUA OLT yang terlihat oleh user (eksplisit)}
        {--full : Token akses penuh (wildcard) gaya lama; wajib bersama --all-olts}
        {--expires-days= : Masa berlaku token dalam hari (1-3650); kosong = tanpa kedaluwarsa}';

    protected $description = 'Terbitkan API key (Sanctum) dengan izin & cakupan OLT eksplisit untuk seorang user';

    private const MAX_EXPIRES_DAYS = 3650;

    public function handle(): int
    {
        $email = (string) $this->argument('email');
        $user = User::query()->where('email', $email)->first();

        if (! $user) {
            $this->error("User dengan email {$email} tidak ditemukan.");

            return self::FAILURE;
        }

        $name = trim((string) $this->option('name'));
        if ($name === '' || mb_strlen($name) > 60) {
            $this->error('--name wajib diisi (maksimal 60 karakter).');

            return self::FAILURE;
        }

        $full = (bool) $this->option('full');
        $allOlts = (bool) $this->option('all-olts');
        $presetOption = $this->option('preset');
        $permissionsOption = $this->option('permissions');
        $oltsOption = $this->option('olts');

        if ($full && (filled($presetOption) || filled($permissionsOption))) {
            $this->error('--full tidak boleh digabung dengan --preset atau --permissions.');

            return self::FAILURE;
        }

        if (filled($presetOption) && filled($permissionsOption)) {
            $this->error('Pilih salah satu: --preset atau --permissions, bukan keduanya.');

            return self::FAILURE;
        }

        // --- Izin ---
        if ($full) {
            $permissions = ['*'];
        } elseif (filled($permissionsOption)) {
            $permissions = $this->parseList((string) $permissionsOption);
            $grantable = array_values(array_filter(
                ApiAbilities::permissions(),
                fn (mixed $p): bool => is_string($p) && $p !== '*',
            ));
            $unknown = array_values(array_diff($permissions, $grantable));

            if ($permissions === [] || $unknown !== []) {
                $this->error('Izin tidak dikenal: '.($unknown === [] ? '(kosong)' : implode(', ', $unknown)));
                $this->line('Izin yang tersedia: '.implode(', ', $grantable));

                return self::FAILURE;
            }
        } else {
            $presetKey = filled($presetOption) ? (string) $presetOption : 'read_only';
            $presets = ApiAbilities::presets();

            if (! array_key_exists($presetKey, $presets)) {
                $this->error("Preset tidak dikenal: {$presetKey}");
                $this->line('Preset yang tersedia: '.implode(', ', array_keys($presets)));

                return self::FAILURE;
            }

            $permissions = array_values($presets[$presetKey]);
        }

        // --- Cakupan OLT (selalu eksplisit) ---
        $oltIds = [];
        if (filled($oltsOption)) {
            $raw = $this->parseList((string) $oltsOption);
            foreach ($raw as $value) {
                if (! ctype_digit($value) || (int) $value < 1) {
                    $this->error("ID OLT tidak valid: {$value}");

                    return self::FAILURE;
                }
                $oltIds[] = (int) $value;
            }
            $oltIds = array_values(array_unique($oltIds));
        }

        if ($allOlts && $oltIds !== []) {
            $this->error('Gunakan --olts ATAU --all-olts, bukan keduanya.');

            return self::FAILURE;
        }

        if (! $allOlts && $oltIds === []) {
            $this->error('Cakupan OLT wajib dipilih eksplisit: tambahkan --olts=<id,id> atau --all-olts.');

            return self::FAILURE;
        }

        if (in_array('*', $permissions, true) && ! $allOlts) {
            $this->error('Token akses penuh (--full / preset full) wajib memakai --all-olts.');

            return self::FAILURE;
        }

        if ($oltIds !== []) {
            $visible = $this->visibleOltIdsFor($user, $oltIds);
            $denied = array_values(array_diff($oltIds, $visible));

            if ($denied !== []) {
                $this->error('OLT tidak ditemukan atau tidak boleh diakses user ini: '.implode(', ', $denied));

                return self::FAILURE;
            }
        }

        // --- Masa berlaku ---
        $expiresAt = null;
        $expiresOption = $this->option('expires-days');
        if (filled($expiresOption)) {
            $days = (string) $expiresOption;
            if (! ctype_digit($days) || (int) $days < 1 || (int) $days > self::MAX_EXPIRES_DAYS) {
                $this->error('--expires-days harus bilangan bulat 1-'.self::MAX_EXPIRES_DAYS.'.');

                return self::FAILURE;
            }
            $expiresAt = now()->addDays((int) $days);
        }

        $token = $user->createToken(
            $name,
            ApiAbilities::forToken($permissions, $oltIds, $allOlts),
            $expiresAt,
        );

        $this->info('Token berhasil dibuat. Simpan baik-baik — hanya ditampilkan sekali ini saja:');
        $this->newLine();
        $this->line($token->plainTextToken);
        $this->newLine();
        $this->line('Izin   : '.implode(', ', $permissions));
        $this->line('OLT    : '.($allOlts ? 'semua OLT' : implode(', ', $oltIds)));
        $this->line('Berlaku: '.($expiresAt ? $expiresAt->toIso8601String() : 'tanpa kedaluwarsa'));
        $this->line('Pakai pada header:  Authorization: Bearer <token di atas>');

        return self::SUCCESS;
    }

    /**
     * @return list<string>
     */
    private function parseList(string $value): array
    {
        return array_values(array_unique(array_filter(
            array_map('trim', explode(',', $value)),
            fn (string $item): bool => $item !== '',
        )));
    }

    /**
     * ID OLT yang terlihat oleh user ini, memakai global scope model (Partner/Demo) yang sama
     * dengan akses web — dijalankan sebagai user tsb lalu dikembalikan ke konteks console.
     *
     * @param  list<int>  $oltIds
     * @return list<int>
     */
    private function visibleOltIdsFor(User $user, array $oltIds): array
    {
        $guard = Auth::guard();
        $previous = $guard->user();
        $guard->setUser($user);

        try {
            return SnmpOlt::query()
                ->whereIn('id', $oltIds)
                ->pluck('id')
                ->map(fn ($id): int => (int) $id)
                ->values()
                ->all();
        } finally {
            if ($previous) {
                $guard->setUser($previous);
            } elseif (method_exists($guard, 'forgetUser')) {
                $guard->forgetUser();
            }
        }
    }
}
