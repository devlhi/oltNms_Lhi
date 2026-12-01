<?php

namespace App\Support;

use App\Models\Scopes\PartnerOltScope;
use InvalidArgumentException;
use Laravel\Sanctum\Contracts\HasAbilities;
use Laravel\Sanctum\PersonalAccessToken;
use Laravel\Sanctum\TransientToken;
use Mockery\MockInterface;

/**
 * Izin (abilities) & cakupan OLT untuk API key / token Sanctum.
 *
 * Format abilities yang disimpan di `personal_access_tokens.abilities`:
 *
 * - `['*']`                      → token penuh lama (login aplikasi, token admin). Perilaku lama
 *                                  dipertahankan: semua rute, semua OLT yang boleh dilihat user.
 * - izin terbatas (lihat {@see permissions()}) + TEPAT SATU penanda cakupan:
 *     - `olt-scope:all`          → semua OLT yang boleh dilihat user pemilik token;
 *     - `olt-scope:restricted`   → hanya OLT `olt:<id>` yang tercantum (boleh kosong = tidak ada).
 *
 * Fail-closed: `null`, token terbatas tanpa penanda cakupan, dua penanda sekaligus, penanda
 * `olt-scope:all` yang tercampur `olt:<id>`, atau `['*']` yang tercampur entri lain akan ditolak /
 * tidak mendapat OLT apa pun. Cakupan token SELALU di-AND-kan dengan {@see PartnerOltScope}
 * (penugasan user) — token tak pernah memperluas akses user.
 *
 * Token terbatas hanya bisa memakai rute yang secara eksplisit menyebut izinnya; rute agregat lain
 * (summary, search, alarm, ODP, peta, ACS, perangkat FCM, foto) tetap khusus token `*`.
 */
final class ApiAbilities
{
    public const WILDCARD = '*';

    public const OLT_READ = 'olt:read';

    public const ONU_RENAME = 'onu:rename';

    /** Ubah VLAN ONU — juga dipakai registrasi ONU (registrasi menulis service-port/VLAN). */
    public const ONU_VLAN = 'onu:vlan';

    public const ONU_CONTROL = 'onu:control';

    public const ONU_DELETE = 'onu:delete';

    public const OLT_VLAN = 'olt:vlan';

    public const OLT_CONFIG_SAVE = 'olt:config:save';

    public const OLT_TELNET = 'olt:telnet';

    public const OLT_SCOPE_ALL = 'olt-scope:all';

    public const OLT_SCOPE_RESTRICTED = 'olt-scope:restricted';

    public const OLT_PREFIX = 'olt:';

    /** Batas jumlah OLT eksplisit per token (kolom abilities berupa teks JSON). */
    public const MAX_OLT_IDS = 1000;

    public const MODE_WILDCARD = 'wildcard';

    public const MODE_ALL = 'all';

    public const MODE_RESTRICTED = 'restricted';

    public const MODE_NONE = 'none';

    /**
     * Seluruh izin bernama yang boleh diterbitkan pada token terbatas.
     *
     * @return list<string>
     */
    public static function permissions(): array
    {
        return [
            self::OLT_READ,
            self::ONU_RENAME,
            self::ONU_VLAN,
            self::ONU_CONTROL,
            self::ONU_DELETE,
            self::OLT_VLAN,
            self::OLT_CONFIG_SAVE,
            self::OLT_TELNET,
        ];
    }

    /**
     * Preset izin untuk UI pengaturan & perintah CLI.
     *
     * @return array<string, list<string>>
     */
    public static function presets(): array
    {
        return [
            'goradius' => [
                self::OLT_READ,
                self::ONU_RENAME,
                self::ONU_VLAN,
                self::ONU_CONTROL,
                self::OLT_CONFIG_SAVE,
            ],
            'read_only' => [self::OLT_READ],
            'full' => [self::WILDCARD],
        ];
    }

    public static function isPermission(string $ability): bool
    {
        return in_array($ability, self::permissions(), true);
    }

    /**
     * Susun array abilities yang siap disimpan ke token.
     *
     * - `['*']` hanya sah bila `$allOlts === true` dan `$oltIds === []` (token penuh tak boleh
     *   tampak terbatas OLT).
     * - Token terbatas: `$allOlts` HARUS dipilih eksplisit; tanpa itu dipakai penanda
     *   `olt-scope:restricted` + `olt:<id>` (daftar kosong = tidak ada OLT).
     *
     * @param  array<int, mixed>  $permissions
     * @param  array<int, mixed>  $oltIds
     * @return list<string>
     *
     * @throws InvalidArgumentException
     */
    public static function forToken(array $permissions, array $oltIds = [], bool $allOlts = false): array
    {
        $normalized = [];
        foreach ($permissions as $permission) {
            if (! is_string($permission)) {
                throw new InvalidArgumentException('API permission must be a string.');
            }
            $normalized[$permission] = true;
        }
        $normalized = array_keys($normalized);

        if (in_array(self::WILDCARD, $normalized, true)) {
            if ($normalized !== [self::WILDCARD]) {
                throw new InvalidArgumentException('Wildcard API permission cannot be combined with other permissions.');
            }
            if (! $allOlts || $oltIds !== []) {
                throw new InvalidArgumentException('Wildcard API tokens must cover all OLTs explicitly.');
            }

            return [self::WILDCARD];
        }

        foreach ($normalized as $permission) {
            if (! self::isPermission($permission)) {
                throw new InvalidArgumentException("Unknown API permission [{$permission}].");
            }
        }

        // Urutan kanonik (urutan permissions()), stabil untuk tampilan & perbandingan.
        $ordered = array_values(array_filter(self::permissions(), fn (string $p) => in_array($p, $normalized, true)));

        if ($allOlts) {
            if ($oltIds !== []) {
                throw new InvalidArgumentException('An all-OLT API token cannot also list explicit OLTs.');
            }

            return [...$ordered, self::OLT_SCOPE_ALL];
        }

        $ids = [];
        foreach ($oltIds as $id) {
            $parsed = self::parseId($id);
            if ($parsed === null) {
                throw new InvalidArgumentException('OLT ids must be positive integers.');
            }
            $ids[$parsed] = true;
        }
        $ids = array_keys($ids);
        sort($ids);

        if (count($ids) > self::MAX_OLT_IDS) {
            throw new InvalidArgumentException('Too many OLTs selected for one API token.');
        }

        return [
            ...$ordered,
            self::OLT_SCOPE_RESTRICTED,
            ...array_map(fn (int $id) => self::OLT_PREFIX.$id, $ids),
        ];
    }

    /**
     * Apakah token ini sesi first-party ({@see TransientToken}) atau token penuh `['*']`.
     * `null` selalu false (fail-closed) — middleware/scope menangani sesi tanpa token secara eksplisit.
     */
    public static function isWildcard(mixed $token): bool
    {
        if ($token === null) {
            return false;
        }

        if ($token instanceof TransientToken) {
            return true;
        }

        $abilities = self::abilitiesOf($token);
        if ($abilities !== null) {
            return array_values(array_unique($abilities)) === [self::WILDCARD];
        }

        return self::safeCan($token, self::WILDCARD);
    }

    /**
     * Apakah cakupan OLT pada token ini dinyatakan secara sah (wildcard, `olt-scope:all` tanpa
     * `olt:<id>`, atau `olt-scope:restricted` tanpa `olt-scope:all`).
     */
    public static function hasValidScope(mixed $token): bool
    {
        if (self::isWildcard($token)) {
            return true;
        }

        if ($token === null) {
            return false;
        }

        $abilities = self::abilitiesOf($token);
        if ($abilities === null) {
            $all = self::safeCan($token, self::OLT_SCOPE_ALL);
            $restricted = self::safeCan($token, self::OLT_SCOPE_RESTRICTED);

            return $all xor $restricted;
        }

        if (in_array(self::WILDCARD, $abilities, true)) {
            return false;
        }

        $all = in_array(self::OLT_SCOPE_ALL, $abilities, true);
        $restricted = in_array(self::OLT_SCOPE_RESTRICTED, $abilities, true);

        if ($all === $restricted) {
            return false;
        }

        if ($all && self::extractOltIds($abilities) !== []) {
            return false;
        }

        return true;
    }

    /** Token punya izin bernama ini (token `*` selalu boleh; `null` selalu ditolak). */
    public static function allows(mixed $token, string $ability): bool
    {
        if ($token === null) {
            return false;
        }

        if (self::isWildcard($token)) {
            return true;
        }

        if ($ability === self::WILDCARD || ! self::isPermission($ability)) {
            return false;
        }

        if (! self::hasValidScope($token)) {
            return false;
        }

        $abilities = self::abilitiesOf($token);
        if ($abilities !== null) {
            return in_array($ability, $abilities, true);
        }

        return self::safeCan($token, $ability);
    }

    /**
     * OLT yang diizinkan TOKEN (sebelum diiriskan dengan penugasan user).
     *
     * @return list<int>|null null = semua OLT yang boleh dilihat user; [] = tidak ada OLT; selain itu id eksplisit.
     */
    public static function allowedOltIds(mixed $token): ?array
    {
        if ($token === null) {
            return [];
        }

        if (self::isWildcard($token)) {
            return null;
        }

        if (! self::hasValidScope($token)) {
            return [];
        }

        $abilities = self::abilitiesOf($token);
        if ($abilities === null) {
            return self::safeCan($token, self::OLT_SCOPE_ALL) ? null : [];
        }

        if (in_array(self::OLT_SCOPE_ALL, $abilities, true)) {
            return null;
        }

        return self::extractOltIds($abilities);
    }

    /** Token boleh menyentuh OLT ini dari sisi cakupan token. */
    public static function allowsOlt(mixed $token, int $oltId): bool
    {
        if ($oltId <= 0) {
            return false;
        }

        $allowed = self::allowedOltIds($token);

        return $allowed === null || in_array($oltId, $allowed, true);
    }

    /**
     * Ringkasan token untuk UI & CLI.
     *
     * @return array{abilities: list<string>, olt_scope_mode: string, olt_ids: list<int>}
     */
    public static function describeToken(mixed $token): array
    {
        if (self::isWildcard($token)) {
            return [
                'abilities' => [self::WILDCARD],
                'olt_scope_mode' => self::MODE_WILDCARD,
                'olt_ids' => [],
            ];
        }

        $abilities = array_values(array_filter(
            self::permissions(),
            fn (string $permission) => self::hasRawPermission($token, $permission),
        ));

        if (! self::hasValidScope($token)) {
            return [
                'abilities' => $abilities,
                'olt_scope_mode' => self::MODE_NONE,
                'olt_ids' => [],
            ];
        }

        $allowed = self::allowedOltIds($token);

        return [
            'abilities' => $abilities,
            'olt_scope_mode' => match (true) {
                $allowed === null => self::MODE_ALL,
                $allowed === [] => self::MODE_NONE,
                default => self::MODE_RESTRICTED,
            },
            'olt_ids' => $allowed ?? [],
        ];
    }

    /**
     * Abilities mentah token bila bisa dibaca dengan pasti (bukan mock Mockery).
     *
     * @return list<string>|null
     */
    private static function abilitiesOf(mixed $token): ?array
    {
        if (is_array($token)) {
            return array_values(array_filter($token, 'is_string'));
        }

        if (! $token instanceof PersonalAccessToken || $token instanceof MockInterface) {
            return null;
        }

        $abilities = $token->getAttribute('abilities');
        if (! is_array($abilities)) {
            return null;
        }

        return array_values(array_filter($abilities, 'is_string'));
    }

    private static function hasRawPermission(mixed $token, string $permission): bool
    {
        if ($token === null) {
            return false;
        }

        $abilities = self::abilitiesOf($token);
        if ($abilities !== null) {
            return in_array($permission, $abilities, true);
        }

        return self::safeCan($token, $permission);
    }

    /**
     * @param  list<string>  $abilities
     * @return list<int>
     */
    private static function extractOltIds(array $abilities): array
    {
        $ids = [];
        foreach ($abilities as $ability) {
            if (preg_match('/^olt:([1-9][0-9]{0,17})$/D', $ability, $match) === 1) {
                $ids[(int) $match[1]] = true;
            }
        }

        $ids = array_keys($ids);
        sort($ids);

        return $ids;
    }

    private static function safeCan(mixed $token, string $ability): bool
    {
        if (! $token instanceof HasAbilities) {
            return false;
        }

        try {
            return $token->can($ability) === true;
        } catch (\Throwable) {
            return false;
        }
    }

    private static function parseId(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value > 0 ? $value : null;
        }

        if (is_string($value) && preg_match('/^[1-9][0-9]{0,17}$/D', $value) === 1) {
            return (int) $value;
        }

        return null;
    }
}
