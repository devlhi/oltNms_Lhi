<?php

namespace App\Services;

use App\Models\SnmpOlt;
use App\Support\CliCredentials;
use App\Support\CliOutputSanitizer;
use App\Support\OltTargetGuard;
use RuntimeException;

class ZteCliProvisioningExecutor
{
    /**
     * Perintah BEST-EFFORT: penolakannya tidak menggagalkan sesi. `terminal length 0` hanya
     * mematikan pager (executor tetap auto-continue `--More--` bila pager hidup) dan `enable`
     * hanya usaha naik privilege. Akun CLI ber-privilege rendah menolak keduanya dengan
     * `%Error 20200 …` padahal `show` sesudahnya tetap berhasil — dulu itu membuat seluruh
     * hasil ditandai gagal (mis. banner merah "gagal membaca running-config" di Configure ONU).
     */
    private const BEST_EFFORT_COMMANDS = ['enable', 'terminal length 0', 'ter len 0'];

    /**
     * @param  bool  $largeOutput  true untuk perintah berukuran besar (mis. `show running-config`
     *                             seluruh OLT): baca dengan toleransi jeda & batas total jauh lebih
     *                             longgar supaya output tak terpotong di tengah.
     * @return array{ok:bool, output:string, error:string|null}
     */
    public function execute(SnmpOlt $olt, string $script, bool $largeOutput = false): array
    {
        return $this->run($olt, $script, false, $largeOutput);
    }

    /**
     * Like execute(), but auto-answers "y" to confirmation prompts (e.g. ONU reboot).
     *
     * @return array{ok:bool, output:string, error:string|null}
     */
    public function executeConfirmable(SnmpOlt $olt, string $script): array
    {
        return $this->run($olt, $script, true);
    }

    /**
     * Simpan running-config ke memori OLT (perintah `write`). Di C300 dengan config besar,
     * `write` bisa HENING ~30 detik sebelum prompt kembali — jadi kita menunggu prompt CLI
     * muncul lagi (patokan {@see self::readUntilIdle()}), dengan ambang jeda yang jauh lebih
     * besar dari durasi hening itu supaya read tak berhenti prematur di tengah write.
     *
     * @return array{ok:bool, output:string, error:string|null}
     */
    public function saveConfig(SnmpOlt $olt): array
    {
        if ($olt->cli_transport !== 'telnet') {
            throw new RuntimeException(__('olt.cli_save_telnet_only'));
        }

        if (! $olt->cli_username || ! $olt->cli_password) {
            throw new RuntimeException(__('olt.cli_save_credentials_missing'));
        }

        CliCredentials::assertSafe($olt);
        OltTargetGuard::assertAllowed($olt);

        $port = $olt->cli_port ?: $olt->defaultCliPort();
        $connection = @fsockopen($olt->ip, $port, $errno, $errstr, 10);

        if (! is_resource($connection)) {
            throw new RuntimeException(__('olt.telnet_connect_failed', ['ip' => $olt->ip, 'port' => $port, 'error' => $errstr, 'errno' => $errno]));
        }

        stream_set_timeout($connection, 2);
        stream_set_blocking($connection, false);

        $output = '';
        $sessionError = null;

        try {
            $output = $this->login($connection, $olt);

            $output .= "\n> write\n";
            fwrite($connection, "write\n");
            // Ambang jeda 75s > durasi hening write (~30s) → hanya prompt yang menghentikan
            // pembacaan; batas keras 120s sebagai jaring pengaman bila OLT ngadat.
            $output .= $this->readUntilIdle($connection, 75.0, true, 120, true);

            $output .= $this->logout($connection);
        } catch (\Throwable $e) {
            $sessionError = $this->cliSessionError($olt, $e);
        } finally {
            if (is_resource($connection)) {
                fclose($connection);
            }
        }

        $output = CliOutputSanitizer::clean($output);
        $error = $sessionError ?? $this->detectError($output);

        return [
            'ok' => $error === null,
            'output' => $this->maskSecrets($output, $olt),
            'error' => $error,
        ];
    }

    /**
     * Seperti execute() tapi membaca tiap perintah SAMPAI prompt CLI kembali (bukan patokan jeda) —
     * untuk output besar yang bisa jeda di tengah stream (mis. `show running-config | include …`),
     * supaya tak terpotong. Cap total = pengaman largeOutput.
     *
     * @return array{ok:bool, output:string, error:string|null}
     */
    public function executeScan(SnmpOlt $olt, string $script): array
    {
        return $this->run($olt, $script, false, true, true);
    }

    /**
     * @return array{ok:bool, output:string, error:string|null}
     */
    private function run(SnmpOlt $olt, string $script, bool $autoConfirmYes, bool $largeOutput = false, bool $waitForPrompt = false): array
    {
        if ($olt->cli_transport !== 'telnet') {
            throw new RuntimeException(__('olt.cli_exec_telnet_only'));
        }

        if (! $olt->cli_username || ! $olt->cli_password) {
            throw new RuntimeException(__('olt.cli_exec_credentials_missing'));
        }

        CliCredentials::assertSafe($olt);
        OltTargetGuard::assertAllowed($olt);

        $port = $olt->cli_port ?: $olt->defaultCliPort();
        $connection = @fsockopen($olt->ip, $port, $errno, $errstr, 10);

        if (! is_resource($connection)) {
            throw new RuntimeException(__('olt.telnet_connect_failed', ['ip' => $olt->ip, 'port' => $port, 'error' => $errstr, 'errno' => $errno]));
        }

        stream_set_timeout($connection, 2);
        stream_set_blocking($connection, false);

        $output = '';
        $sessionError = null;

        try {
            $output = $this->login($connection, $olt);

            foreach ($this->commands($script) as $command) {
                $output .= "\n> {$command}\n";
                fwrite($connection, $command."\n");
                // Output besar (running-config penuh) bisa streaming puluhan detik tanpa jeda pager
                // (terminal length 0) — pakai toleransi jeda & batas total yang jauh lebih longgar.
                $output .= $largeOutput
                    ? $this->readUntilIdle($connection, 4.0, $autoConfirmYes, 240, $waitForPrompt)
                    : $this->readUntilIdle($connection, 1.25, $autoConfirmYes, 45, $waitForPrompt);
            }

            $output .= $this->logout($connection);
        } catch (\Throwable $e) {
            // OLT memutus telnet di tengah sesi (mis. broken pipe saat write, telnet
            // diblokir ACL manajemen, atau daemon telnet OLT tidak aktif) — ubah jadi
            // error yang bisa ditampilkan alih-alih exception yang membuat halaman 500.
            $sessionError = $this->cliSessionError($olt, $e);
        } finally {
            if (is_resource($connection)) {
                fclose($connection);
            }
        }

        $output = CliOutputSanitizer::clean($output);
        $error = $sessionError ?? $this->detectError($output);

        return [
            'ok' => $error === null,
            'output' => $this->maskSecrets($output, $olt),
            'error' => $error,
        ];
    }

    /**
     * @param  resource  $connection
     */
    private function login($connection, SnmpOlt $olt): string
    {
        $response = $this->readUntilIdle($connection, expectedPromptRegex: '/(?:user ?name|login|password|passwd)\s*:\s*$/i');
        $output = $response;

        if (preg_match('/(?:user ?name|login)\s*:\s*$/i', $response)) {
            fwrite($connection, $olt->cli_username."\n");
            $response = $this->readUntilIdle($connection, expectedPromptRegex: '/(?:password|passwd)\s*:\s*$/i');
            $output .= $response;
        }

        if ($this->hasPasswordPrompt($response)) {
            fwrite($connection, $olt->cli_password."\n");
            $output .= $this->readUntilIdle($connection);
        }

        return $output.$this->enterPrivileged($connection, $olt, $output);
    }

    /**
     * Naik ke privileged mode bila sesi mendarat di user-mode prompt (`ZXAN>`).
     *
     * Akun CLI ber-privilege rendah mendarat di `>`, dan di situ `terminal length 0`
     * (pager off) ditolak `%Error 20200: Invalid input detected at '^' marker` — padahal
     * hampir semua fitur CLI ZTE mendahului `show`-nya dengan perintah itu. Sifatnya
     * BEST-EFFORT: `enable` dicoba sekali (password enable memakai password CLI bila
     * diminta) dan penolakannya tidak menggagalkan sesi ({@see self::BEST_EFFORT_COMMANDS}),
     * jadi OLT yang tak punya/tak butuh `enable` tetap berjalan seperti sebelumnya.
     *
     * @param  resource  $connection
     */
    private function enterPrivileged($connection, SnmpOlt $olt, string $loginOutput): string
    {
        if (! $this->hasUserModePrompt($loginOutput)) {
            return '';
        }

        fwrite($connection, "enable\n");
        $passwordPrompt = '/(?:password|passwd)\s*:\s*$/i';
        $output = "\n> enable\n".$this->readUntilIdle($connection, expectedPromptRegex: $passwordPrompt);

        // Sebagian firmware meminta password enable; ZTE lazimnya menerima password CLI yang sama.
        // Deteksi HARUS di ekor output (prompt `Password:`), bukan `str_contains` — banner login
        // firmware ini memuat kata "password" ("% The password is not strong …").
        if ($this->hasPasswordPrompt($output)) {
            fwrite($connection, $olt->cli_password."\n");
            $output .= $this->readUntilIdle($connection, expectedPromptRegex: $passwordPrompt);

            // Password enable ditolak → OLT mengulang prompt. Kosongkan dengan baris kosong
            // supaya perintah berikutnya tidak ikut termakan sebagai percobaan password.
            for ($i = 0; $i < 2 && $this->hasPasswordPrompt($output); $i++) {
                fwrite($connection, "\n");
                $output .= $this->readUntilIdle($connection, expectedPromptRegex: $passwordPrompt);
            }
        }

        if ($this->hasPasswordPrompt($output)) {
            throw new RuntimeException(__('olt.cli_login_failed'));
        }

        return $output;
    }

    /** @param resource $connection */
    private function logout($connection): string
    {
        fwrite($connection, "exit\n");
        $output = $this->readUntilIdle(
            $connection, 0.8, false, 10,
            expectedPromptRegex: '/(?:confirm to logout without saving|yes\/no|y\/n)[^\r\n]*$/i',
            allowEof: true,
        );

        if (preg_match('/confirm to logout without saving|yes\/no|y\/n/i', $output)) {
            fwrite($connection, "no\n");
            $output .= $this->readUntilIdle($connection, 0.8, false, 10, allowEof: true);
        }

        return $output;
    }

    /**
     * Ringkas kegagalan sesi CLI (mis. broken pipe saat OLT memutus telnet) menjadi
     * pesan yang aman ditampilkan ke pengguna, dengan rahasia tetap tersamar.
     */
    private function cliSessionError(SnmpOlt $olt, \Throwable $e): string
    {
        $port = $olt->cli_port ?: $olt->defaultCliPort();
        $detail = trim($e->getMessage());

        $message = __('olt.cli_session_dropped', ['ip' => $olt->ip, 'port' => $port])
            .($detail !== '' ? __('olt.cli_session_detail', ['detail' => $detail]) : '');

        return $this->maskSecrets($message, $olt);
    }

    /**
     * A command is complete only once a CLI prompt returns. Login/enable may additionally expect
     * a credential prompt; only the explicit logout path accepts EOF. Idle and hard deadlines
     * without a prompt are failures, never successful partial output.
     *
     * @param  resource  $connection
     */
    private function readUntilIdle($connection, float $quietSeconds = 1.25, bool $autoConfirmYes = false, float $maxTotalSeconds = 45, bool $waitForPrompt = false, ?string $expectedPromptRegex = null, bool $allowEof = false): string
    {
        $output = '';
        $hardStart = microtime(true);
        $lastRead = $hardStart;
        $confirms = 0;

        while (true) {
            $now = microtime(true);
            if (($now - $hardStart) >= $maxTotalSeconds) {
                throw new RuntimeException(__('olt.cli_read_timeout'));
            }

            $chunk = fread($connection, 8192);
            if ($chunk === false) {
                throw new RuntimeException(__('olt.cli_read_failed'));
            }

            if ($chunk === '') {
                // A prompt must precede closure; silence or truncated output cannot prove success.
                if (feof($connection)) {
                    if ($allowEof) {
                        return $this->stripPagerPrompts($output);
                    }

                    throw new RuntimeException(__('olt.cli_read_eof'));
                }

                if ((stream_get_meta_data($connection)['timed_out'] ?? false)
                    || (! $waitForPrompt && $output !== '' && ($now - $lastRead) >= $quietSeconds)) {
                    throw new RuntimeException(__('olt.cli_read_timeout'));
                }

                usleep(30_000);

                continue;
            }

            $output .= $chunk;
            $lastRead = microtime(true);

            if ($this->hasPagerPrompt($output)) {
                fwrite($connection, "\n");
                $output = $this->stripPagerPrompts($output);

                continue;
            }

            if ($autoConfirmYes && $confirms < 3 && $this->hasConfirmPrompt($output)) {
                fwrite($connection, "y\n");
                $confirms++;
                $output = $this->stripConfirmPrompts($output);

                continue;
            }

            if ($this->hasCliPrompt($output) || $this->hasUserModePrompt($output)
                || ($expectedPromptRegex !== null && preg_match($expectedPromptRegex, $output))) {
                return $this->stripPagerPrompts($output);
            }
        }
    }

    /**
     * @return array<int, string>
     */
    private function commands(string $script): array
    {
        return collect(explode("\n", $script))
            ->map(fn (string $line) => trim($line))
            ->filter(fn (string $line) => $line !== '')
            ->values()
            ->all();
    }

    /**
     * Scan CLI output for rejected commands and return a human summary naming the
     * exact command(s) the OLT refused, or null if everything was accepted.
     *
     * ZTE reports failures as `%Code <n>: …` / `%Error …` lines right after the
     * offending `> command`. The benign `%Info …` config-mode banner is ignored.
     * Returning non-null flips the result to "not ok" so the UI flags a partial
     * failure instead of falsely reporting success.
     */
    private function detectError(string $output): ?string
    {
        $lastCommand = null;
        $failures = [];

        foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
            $trimmed = trim($line);

            if ($trimmed === '') {
                continue;
            }

            if (str_starts_with($trimmed, '> ')) {
                $lastCommand = trim(substr($trimmed, 2));

                continue;
            }

            if (! $this->isErrorLine($trimmed)) {
                continue;
            }

            if ($lastCommand !== null && in_array(strtolower($lastCommand), self::BEST_EFFORT_COMMANDS, true)) {
                continue;
            }

            $failures[] = ($lastCommand !== null && $lastCommand !== '')
                ? "`{$lastCommand}` → {$trimmed}"
                : $trimmed;
        }

        if ($failures === []) {
            return null;
        }

        return implode('; ', array_values(array_unique($failures)));
    }

    private function isErrorLine(string $line): bool
    {
        // `%Info …` is the benign "Enter configuration commands" banner, and the
        // login warning "% The password is not strong …" is not a config error.
        if (str_starts_with($line, '%Info') || stripos($line, 'password is not strong') !== false) {
            return false;
        }

        return preg_match(
            '/(%Code\b|%Error\b|invalid input|unknown command|incomplete command|command failed|operation is forbidden|already exist|conflicting with|error:)/i',
            $line,
        ) === 1;
    }

    private function maskSecrets(string $output, SnmpOlt $olt): string
    {
        $values = array_filter([
            $olt->cli_password,
        ]);

        foreach ($values as $value) {
            $output = str_replace((string) $value, '********', $output);
        }

        return trim($output);
    }

    private function hasPagerPrompt(string $output): bool
    {
        return preg_match('/(--More--|----\s*More\s*----|<---\s*More\s*--->|press\s+(enter|return|any key)\s+to\s+continue)/i', $output) === 1;
    }

    private function hasCliPrompt(string $output): bool
    {
        return preg_match('/(?:^|[\r\n])[A-Za-z0-9_.()\/-]+(?:\(config[^\)]*\))?#[ \t]*$/', rtrim($output, "\r\n")) === 1;
    }

    private function hasPasswordPrompt(string $output): bool
    {
        return preg_match('/(?:password|passwd)\s*:\s*$/i', rtrim($output)) === 1;
    }

    /**
     * Prompt user-mode ZTE (`ZXAN>`) di akhir output — lawan dari {@see self::hasCliPrompt()}
     * yang hanya mengenali prompt privileged (`…#`).
     */
    private function hasUserModePrompt(string $output): bool
    {
        return preg_match('/(?:^|[\r\n])[A-Za-z0-9_.()\/-]+>[ \t]*$/', rtrim($output, "\r\n")) === 1;
    }

    private function stripPagerPrompts(string $output): string
    {
        return preg_replace('/(--More--|----\s*More\s*----|<---\s*More\s*--->|press\s+(enter|return|any key)\s+to\s+continue)/i', '', $output) ?? $output;
    }

    private function hasConfirmPrompt(string $output): bool
    {
        return preg_match('/(\(y\/n\)|\[y\/n\]|yes\/no|are you sure|confirm to reboot|continue\?)/i', $output) === 1;
    }

    private function stripConfirmPrompts(string $output): string
    {
        return preg_replace('/(\(y\/n\)|\[y\/n\]|yes\/no|are you sure|confirm to reboot|continue\?)/i', '', $output) ?? $output;
    }
}
