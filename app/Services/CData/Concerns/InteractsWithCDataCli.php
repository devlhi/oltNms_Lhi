<?php

namespace App\Services\CData\Concerns;

use App\Models\SnmpOlt;
use App\Support\CliCredentials;
use App\Support\OltTargetGuard;
use App\Support\Telnet\TelnetIacFilter;
use RuntimeException;

/**
 * Plumbing telnet bersama untuk CLI C-Data (read & write). Baca **berbasis prompt** (berhenti begitu
 * prompt `#`/`>` muncul) supaya cepat. Login prompt `User name:`/`Password:` CRLF strict.
 */
trait InteractsWithCDataCli
{
    /** @var list<string> */
    private array $cliErrorNeedles = [
        'invalid input', 'unknown command', 'ambiguous command', 'incomplete command',
        'command rejected', 'permission denied', 'authorization failed', 'not support',
        'operation failed', 'failure:', '% bad', '% invalid', '% command', '% there is no',
        // FD1608S V3 (29 Sep 2026): `% Command incomplete.` & `Incorrect F/S parameters [0/0/1]!`.
        'command incomplete', 'incorrect f/s', 'error:',
    ];

    private ?TelnetIacFilter $cliIacFilter = null;

    /**
     * Buka telnet, login, masuk level enable. Pemanggil wajib fclose() di finally.
     *
     * @return resource
     */
    protected function openCliSession(SnmpOlt $olt)
    {
        if ($olt->cli_transport !== 'telnet') {
            throw new RuntimeException(__('cdata.cli_telnet_only'));
        }

        CliCredentials::assertSafe($olt);
        OltTargetGuard::assertAllowed($olt);

        $connection = @fsockopen($olt->ip, (int) ($olt->cli_port ?: 23), $errno, $errstr, 10);
        if (! $connection) {
            throw new RuntimeException(__('cdata.telnet_connect_failed', ['message' => $errstr, 'code' => $errno]));
        }

        stream_set_timeout($connection, 2);
        stream_set_blocking($connection, false);
        $this->cliIacFilter = new TelnetIacFilter;

        try {
            $this->cliReadUntil($connection, '/(user ?name|login|username)\s*:\s*$/i', 8);
            fwrite($connection, $olt->cli_username."\r\n");
            $this->cliReadUntil($connection, '/(password|passwd)\s*:\s*$/i', 8);
            fwrite($connection, ((string) $olt->cli_password)."\r\n");
            $loginOut = $this->cliReadUntil($connection, '/[\w\-.]+\s*[>#]\s*$/', 8);
            if (! str_ends_with(rtrim($loginOut), '#')) {
                fwrite($connection, "enable\r\n");
                $enableOut = $this->cliReadUntil($connection, '/#\s*$/', 6);
                if (($err = $this->cliDetectError($enableOut)) !== null) {
                    throw new RuntimeException(__('cdata.cli_rejected', ['command' => 'enable', 'error' => $err]));
                }
            }
        } catch (\Throwable $exception) {
            $this->cliIacFilter = null;
            fclose($connection);

            throw $exception;
        }

        return $connection;
    }

    /**
     * Kirim satu command, baca sampai prompt `#` (enable/config/interface).
     *
     * @param  resource  $connection
     */
    protected function cliCommand($connection, string $command, float $max, bool $answerPager = false): string
    {
        fwrite($connection, $command."\r\n");

        return $this->cliReadUntil($connection, '/#\s*$/', $max, $answerPager);
    }

    /**
     * Baca sampai $promptRegex muncul di ekor buffer (atau total > $max). Auto-jawab pager (spasi)
     * dan konfirmasi y/n bila $answerConfirm.
     *
     * @param  resource  $connection
     */
    protected function cliReadUntil($connection, string $promptRegex, float $max, bool $answerPager = false, bool $answerConfirm = false): string
    {
        $buffer = '';
        $start = microtime(true);

        while (microtime(true) - $start < $max) {
            $chunk = fread($connection, 8192);

            if ($chunk === false) {
                throw new RuntimeException(__('olt.cli_read_failed'));
            }

            if ($chunk === '') {
                if (feof($connection)) {
                    throw new RuntimeException(__('olt.cli_read_eof'));
                }

                if (stream_get_meta_data($connection)['timed_out'] ?? false) {
                    throw new RuntimeException(__('olt.cli_read_timeout'));
                }

                usleep(30_000);

                continue;
            }

            $filter = $this->cliIacFilter ??= new TelnetIacFilter;
            [$clean, $reply] = $filter->feed($chunk);
            if ($reply !== '') {
                @fwrite($connection, $reply);
            }
            if ($clean === '') {
                continue;
            }

            $buffer .= $clean;

            if ($answerPager && preg_match('/--\s*more\s*--|press any key|\(more\)|next page/i', $clean)) {
                fwrite($connection, ' ');

                continue;
            }

            if ($answerConfirm && preg_match('/\[y\/n\]|\(y\/n\)|\byes\/no\b|are you sure|confirm/i', $clean)) {
                fwrite($connection, "y\r\n");

                continue;
            }

            if (preg_match($promptRegex, substr($buffer, -160))) {
                return $buffer;
            }
        }

        throw new RuntimeException(__('olt.cli_read_timeout'));
    }

    protected function cliDetectError(string $output): ?string
    {
        $lower = strtolower($output);

        foreach ($this->cliErrorNeedles as $needle) {
            if (str_contains($lower, $needle)) {
                return $needle;
            }
        }

        return null;
    }
}
