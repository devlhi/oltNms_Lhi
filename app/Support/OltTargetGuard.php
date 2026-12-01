<?php

namespace App\Support;

use App\Models\SnmpOlt;
use RuntimeException;

/**
 * Penjaga alamat tujuan koneksi OLT (CLI telnet, proxy telnet web, klien web HSGQ).
 *
 * Server NMS sendiri yang membuka socket ke `ip:cli_port` sebuah OLT, dan proxy telnet
 * meneruskan byte dari browser apa adanya. Tanpa penjaga, akun yang berhak menambah OLT
 * bisa memakai server ini sebagai jembatan ke alamat mana pun yang terjangkau darinya —
 * termasuk layanan internal yang tak punya autentikasi sendiri (ACS/TR-069, panel
 * manajemen, basis data) dan layanan loopback mesin ini.
 *
 * Aturannya:
 *  - Alamat yang tak pernah menjadi OLT selalu ditolak: 0.0.0.0/8, loopback, link-local,
 *    multicast/cadangan, alamat server NMS ini sendiri, dan daftar
 *    `NMS_OLT_BLOCKED_CIDRS` (lihat `config/olt.php`).
 *  - OLT GLOBAL (dibuat staf Pusat) bebas di luar daftar itu — VLAN manajemen, tunnel,
 *    dan blok publik ISP memang tempatnya.
 *  - OLT milik PARTNER hanya boleh di jalur yang disiapkan admin lewat
 *    `NMS_OLT_PARTNER_CIDRS`. Daftar kosong = partner tidak boleh menambah OLT sendiri
 *    (OLT untuk partner dibuat staf Pusat lalu di-assign ke dia).
 *
 * Validasi form memakai {@see allowsAddress()}; titik sambung (proxy telnet, klien CLI tiap
 * family) memeriksa ulang lewat {@see assertAllowed()} supaya baris OLT yang tersimpan
 * sebelum aturan ini berlaku ikut tertahan.
 */
final class OltTargetGuard
{
    /** @var array<int, string> */
    private const ALWAYS_BLOCKED = [
        '0.0.0.0/8',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '224.0.0.0/4',
        '240.0.0.0/4',
        '::/96', // unspecified, loopback, IPv4-compatible
        'fe80::/10', // link-local
        'fc00::/7', // unique-local (including metadata endpoints)
        'ff00::/8', // multicast
        '64:ff9b::/96', // well-known NAT64
        '64:ff9b:1::/48', // local-use NAT64
        '2001::/32', // Teredo
        '2002::/16', // 6to4
        '100::/64', // discard-only
    ];

    /** @var array<int, string>|null */
    private static ?array $ownHostCache = null;

    public static function allows(SnmpOlt $olt): bool
    {
        return self::allowsAddress((string) $olt->ip, $olt->owner_user_id);
    }

    /**
     * @throws RuntimeException bila alamat OLT ini tidak boleh dihubungi
     */
    public static function assertAllowed(SnmpOlt $olt): void
    {
        if (self::allows($olt)) {
            return;
        }

        throw new RuntimeException(__($olt->owner_user_id === null
            ? 'olt.target_not_allowed'
            : 'olt.target_partner_range'));
    }

    public static function allowsAddress(string $ip, ?int $ownerUserId): bool
    {
        $ip = trim($ip);

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            if (self::inCidrs($ip, self::blockedCidrs())) {
                return false;
            }

            if ($ownerUserId === null) {
                return true;
            }

            $partnerCidrs = config('olt.target_guard.partner_cidrs', []);

            return is_array($partnerCidrs) && $partnerCidrs !== [] && self::inCidrs($ip, $partnerCidrs);
        }

        // IPv6 tidak pernah dipakai OLT partner; untuk OLT Pusat tolak bentuk yang berujung
        // ke mesin ini sendiri atau membungkus IPv4 terlarang.
        if ($ownerUserId !== null || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return false;
        }

        if (self::inCidrs($ip, self::blockedCidrs())) {
            return false;
        }

        $bin = (string) inet_pton($ip);

        // ::ffff:a.b.c.d (IPv4-mapped) dinilai sebagai IPv4-nya.
        if (substr($bin, 0, 12) === str_repeat("\0", 10)."\xFF\xFF") {
            return self::allowsAddress((string) inet_ntop(substr($bin, 12)), $ownerUserId);
        }

        return true;
    }

    /**
     * Alamat yang selalu ditolak: daftar bawaan + `NMS_OLT_BLOCKED_CIDRS` + alamat mesin ini.
     *
     * @return array<int, string>
     */
    public static function blockedCidrs(): array
    {
        $extra = config('olt.target_guard.blocked_cidrs', []);

        return array_values(array_unique(array_merge(
            self::ALWAYS_BLOCKED,
            is_array($extra) ? $extra : [],
            self::ownHostCidrs(),
        )));
    }

    /**
     * Alamat IPv4/IPv6 mesin ini (best-effort): tujuannya menolak OLT yang menunjuk server NMS
     * sendiri, tempat layanan internal biasanya mendengarkan. Disimpan di cache proses
     * karena alamat mesin tak berubah selama proses hidup.
     *
     * @return array<int, string>
     */
    private static function ownHostCidrs(): array
    {
        if (self::$ownHostCache !== null) {
            return self::$ownHostCache;
        }

        $ips = [];

        $serverAddr = $_SERVER['SERVER_ADDR'] ?? null;
        if (is_string($serverAddr) && $serverAddr !== '') {
            $ips[] = $serverAddr;
        }

        // Enumerate local interfaces, including IPv6, without a DNS lookup.
        foreach (@net_get_interfaces() ?: [] as $interface) {
            foreach ($interface['unicast'] ?? [] as $address) {
                if (is_string($address['address'] ?? null)) {
                    $ips[] = $address['address'];
                }
            }
        }

        $cidrs = [];
        foreach ($ips as $ip) {
            // Interface IPv6 addresses may carry a zone identifier (e.g. %eth0).
            $ip = explode('%', $ip, 2)[0];
            if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                $cidrs[] = $ip.(str_contains($ip, ':') ? '/128' : '/32');
            }
        }

        return self::$ownHostCache = array_values(array_unique($cidrs));
    }

    /**
     * @param  array<int, string>  $cidrs
     */
    private static function inCidrs(string $ip, array $cidrs): bool
    {
        $address = @inet_pton($ip);

        if ($address === false) {
            return false;
        }

        foreach ($cidrs as $cidr) {
            if (! is_string($cidr) || ! str_contains($cidr, '/')) {
                continue;
            }

            [$net, $bits] = explode('/', trim($cidr), 2);
            $network = @inet_pton($net);

            if ($network === false || strlen($network) !== strlen($address)
                || ! ctype_digit($bits) || (int) $bits > strlen($address) * 8) {
                continue;
            }

            $bits = (int) $bits;
            $bytes = intdiv($bits, 8);
            $remaining = $bits % 8;

            if (substr($address, 0, $bytes) !== substr($network, 0, $bytes)) {
                continue;
            }

            if ($remaining === 0) {
                return true;
            }

            $mask = (0xFF << (8 - $remaining)) & 0xFF;
            if ((ord($address[$bytes]) & $mask) === (ord($network[$bytes]) & $mask)) {
                return true;
            }
        }

        return false;
    }
}
