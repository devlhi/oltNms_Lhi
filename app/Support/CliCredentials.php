<?php

namespace App\Support;

use App\Models\SnmpOlt;
use RuntimeException;

/**
 * Penjaga karakter kontrol pada kredensial CLI OLT (username & password).
 *
 * Kredensial CLI ditulis langsung ke soket telnet/SSH. Karakter kontrol ASCII 0–31
 * (termasuk CR/LF/NUL/ESC/TAB) atau DEL (0x7F) dapat memotong baris login dan
 * menyuntikkan perintah CLI tambahan. Spasi cetak (0x20) dan tanda baca tetap
 * diizinkan; nilai yang tersimpan tidak pernah diubah secara diam-diam.
 */
final class CliCredentials
{
    public const CONTROL_CHAR_PATTERN = '/[\x00-\x1F\x7F]/';

    /**
     * Aturan validasi Laravel untuk kolom `cli_username` / `cli_password`.
     */
    public static function validationRule(): string
    {
        return 'not_regex:'.self::CONTROL_CHAR_PATTERN;
    }

    /**
     * Apakah satu nilai kredensial bebas dari karakter kontrol ASCII 0–31 dan DEL (0x7F).
     */
    public static function isSafeValue(?string $value): bool
    {
        if ($value === null || $value === '') {
            return true;
        }

        return preg_match(self::CONTROL_CHAR_PATTERN, $value) !== 1;
    }

    /**
     * Apakah `cli_username` dan `cli_password` milik OLT ini aman ditulis ke soket CLI.
     */
    public static function isSafe(SnmpOlt $olt): bool
    {
        return self::isSafeValue($olt->cli_username)
            && self::isSafeValue($olt->cli_password);
    }

    /**
     * Tolak kredensial CLI yang memuat karakter kontrol sebelum membuka/menulis soket.
     * Pesan galat tidak pernah menyertakan nilai kredensial.
     *
     * @throws RuntimeException bila username atau password CLI memuat karakter kontrol
     */
    public static function assertSafe(SnmpOlt $olt): void
    {
        if (self::isSafe($olt)) {
            return;
        }

        throw new RuntimeException(__('olt.cli_credentials_invalid'));
    }
}
