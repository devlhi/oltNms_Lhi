<?php

namespace Tests\Unit;

use App\Models\SnmpOlt;
use App\Services\CData\CDataCliWriteService;
use App\Services\Hioso\HiosoCliWriteService;
use App\Services\ZteCliProvisioningExecutor;
use PHPUnit\Framework\Attributes\DataProvider;
use ReflectionMethod;
use RuntimeException;
use Tests\TestCase;

/** In-memory duplex stream: no sockets, filesystem, or network. */
class ReliabilityCliStream
{
    public mixed $context;

    public static array $chunks = [];

    public static string $written = '';

    public static bool $eof = false;

    public static ?string $afterReply = null;

    public function stream_open($path, $mode, $options, &$openedPath): bool
    {
        return true;
    }

    public function stream_read($count): string
    {
        return array_shift(self::$chunks) ?? '';
    }

    public function stream_write($data): int
    {
        self::$written .= $data;
        if (self::$afterReply !== null) {
            self::$chunks[] = self::$afterReply;
            self::$afterReply = null;
        }

        return strlen($data);
    }

    public function stream_eof(): bool
    {
        return self::$eof && self::$chunks === [];
    }

    public function stream_stat(): array
    {
        return [];
    }
}

class CliReaderReliabilityTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        app()->setLocale('en');
        stream_wrapper_register('reliability-cli', ReliabilityCliStream::class);
        ReliabilityCliStream::$chunks = [];
        ReliabilityCliStream::$written = '';
        ReliabilityCliStream::$eof = false;
        ReliabilityCliStream::$afterReply = null;
    }

    protected function tearDown(): void
    {
        stream_wrapper_unregister('reliability-cli');
        parent::tearDown();
    }

    private function invoke(object $reader, string $method, array $arguments): mixed
    {
        return (new ReflectionMethod($reader, $method))->invokeArgs($reader, $arguments);
    }

    private function read(string $family, $stream, float $deadline = 0.06): string
    {
        return match ($family) {
            'zte' => $this->invoke(new ZteCliProvisioningExecutor, 'readUntilIdle', [$stream, 0.03, false, $deadline]),
            'cdata' => $this->invoke(new CDataCliWriteService, 'cliReadUntil', [$stream, '/#\s*$/', $deadline]),
            'hioso' => $this->invoke(new HiosoCliWriteService, 'readUntil', [$stream, '/#\s*$/', $deadline]),
        };
    }

    public static function families(): array
    {
        return [['zte'], ['cdata'], ['hioso']];
    }

    #[DataProvider('families')]
    public function test_eof_without_prompt_is_not_success(string $family): void
    {
        foreach (['', "partial response\r\n"] as $response) {
            $stream = fopen('php://memory', 'r+');
            fwrite($stream, $response);
            rewind($stream);
            try {
                $this->read($family, $stream);
                $this->fail('EOF must not return successful partial output.');
            } catch (RuntimeException $exception) {
                $this->assertSame(__('olt.cli_read_eof'), $exception->getMessage());
            } finally {
                fclose($stream);
            }
        }
    }

    #[DataProvider('families')]
    public function test_silence_with_or_without_partial_output_is_a_bounded_failure(string $family): void
    {
        foreach ([[], ['partial response']] as $chunks) {
            ReliabilityCliStream::$chunks = $chunks;
            $stream = fopen('reliability-cli://session', 'r+');
            $start = microtime(true);
            try {
                $this->read($family, $stream);
                $this->fail('Silence without a prompt must fail.');
            } catch (RuntimeException $exception) {
                $this->assertSame(__('olt.cli_read_timeout'), $exception->getMessage());
                $this->assertLessThan(0.5, microtime(true) - $start);
            } finally {
                fclose($stream);
            }
        }
    }

    #[DataProvider('families')]
    public function test_complete_prompt_is_accepted_even_when_stream_ends_next(string $family): void
    {
        $stream = fopen('php://memory', 'r+');
        fwrite($stream, "done\r\nOLT(config)# ");
        rewind($stream);
        try {
            $this->assertSame("done\r\nOLT(config)# ", $this->read($family, $stream));
        } finally {
            fclose($stream);
        }
    }

    #[DataProvider('families')]
    public function test_login_username_and_password_prompts_are_valid_when_expected(string $family): void
    {
        foreach (['Username: ', 'Password: '] as $prompt) {
            $stream = fopen('php://memory', 'r+');
            fwrite($stream, $prompt);
            rewind($stream);
            $regex = '/(?:username|password)\s*:\s*$/i';
            try {
                $response = match ($family) {
                    'zte' => $this->invoke(new ZteCliProvisioningExecutor, 'readUntilIdle', [$stream, 0.03, false, 0.06, false, $regex]),
                    'cdata' => $this->invoke(new CDataCliWriteService, 'cliReadUntil', [$stream, $regex, 0.06]),
                    'hioso' => $this->invoke(new HiosoCliWriteService, 'readUntil', [$stream, $regex, 0.06]),
                };
                $this->assertSame($prompt, $response);
            } finally {
                fclose($stream);
            }
        }
    }

    public function test_zte_wait_for_prompt_enforces_hard_deadline_after_partial_response(): void
    {
        ReliabilityCliStream::$chunks = ['Building configuration...'];
        $stream = fopen('reliability-cli://session', 'r+');
        try {
            $this->expectException(RuntimeException::class);
            $this->expectExceptionMessage(__('olt.cli_read_timeout'));
            $this->invoke(new ZteCliProvisioningExecutor, 'readUntilIdle', [$stream, 0.01, false, 0.06, true]);
        } finally {
            fclose($stream);
        }
    }

    public function test_zte_user_mode_prompt_and_rejected_best_effort_enable_remain_valid(): void
    {
        ReliabilityCliStream::$chunks = ["%Error 20200: Invalid input\r\nZXAN>"];
        $stream = fopen('reliability-cli://session', 'r+');
        try {
            $output = $this->invoke(new ZteCliProvisioningExecutor, 'readUntilIdle', [$stream, 0.03, false, 0.06]);
            $this->assertStringEndsWith('ZXAN>', $output);
            $this->assertNull($this->invoke(new ZteCliProvisioningExecutor, 'detectError', ["> enable\n".$output]));
        } finally {
            fclose($stream);
        }
    }

    public function test_zte_enter_privileged_uses_memory_peer_and_preserves_rejected_enable(): void
    {
        foreach (['OLT#', "%Error 20200: Invalid input\r\nZXAN>"] as $reply) {
            ReliabilityCliStream::$chunks = [];
            ReliabilityCliStream::$written = '';
            ReliabilityCliStream::$afterReply = $reply;
            $stream = fopen('reliability-cli://session', 'r+');
            try {
                $output = $this->invoke(new ZteCliProvisioningExecutor, 'enterPrivileged', [$stream, new SnmpOlt, "Welcome\r\nZXAN>"]);
                $this->assertSame("enable\n", ReliabilityCliStream::$written);
                $this->assertStringContainsString($reply, $output);
                $this->assertNull($this->invoke(new ZteCliProvisioningExecutor, 'detectError', [$output]));
            } finally {
                fclose($stream);
            }
        }
    }

    public function test_zte_privileged_login_skips_enable_with_memory_peer(): void
    {
        $stream = fopen('reliability-cli://session', 'r+');
        try {
            $this->assertSame('', $this->invoke(new ZteCliProvisioningExecutor, 'enterPrivileged', [$stream, new SnmpOlt, "Welcome\r\nOLT#"]));
            $this->assertSame('', ReliabilityCliStream::$written);
        } finally {
            fclose($stream);
        }
    }

    public function test_zte_eof_is_allowed_only_on_explicit_logout(): void
    {
        ReliabilityCliStream::$eof = true;
        $stream = fopen('reliability-cli://session', 'r+');
        try {
            $this->assertSame('', $this->invoke(new ZteCliProvisioningExecutor, 'logout', [$stream]));
            $this->assertSame("exit\n", ReliabilityCliStream::$written);
        } finally {
            fclose($stream);
        }
    }

    #[DataProvider('families')]
    public function test_confirmation_requires_a_response_after_the_answer(string $family): void
    {
        ReliabilityCliStream::$chunks = ['Are you sure [y/n]'];
        ReliabilityCliStream::$eof = true;
        $stream = fopen('reliability-cli://session', 'r+');
        try {
            match ($family) {
                'zte' => $this->invoke(new ZteCliProvisioningExecutor, 'readUntilIdle', [$stream, 0.03, true, 0.06]),
                'cdata' => $this->invoke(new CDataCliWriteService, 'cliReadUntil', [$stream, '/#\s*$/', 0.06, false, true]),
                'hioso' => $this->invoke(new HiosoCliWriteService, 'readUntil', [$stream, '/#\s*$/', 0.06, true]),
            };
            $this->fail('Answering yes does not establish command completion.');
        } catch (RuntimeException $exception) {
            $this->assertSame(__('olt.cli_read_eof'), $exception->getMessage());
            $this->assertStringContainsString('y', ReliabilityCliStream::$written);
        } finally {
            fclose($stream);
        }
    }

    #[DataProvider('families')]
    public function test_confirmation_finishes_only_after_returned_prompt(string $family): void
    {
        ReliabilityCliStream::$chunks = ['Are you sure [y/n]'];
        ReliabilityCliStream::$afterReply = "Done\r\nOLT#";
        $stream = fopen('reliability-cli://session', 'r+');
        try {
            $output = match ($family) {
                'zte' => $this->invoke(new ZteCliProvisioningExecutor, 'readUntilIdle', [$stream, 0.03, true, 0.06]),
                'cdata' => $this->invoke(new CDataCliWriteService, 'cliReadUntil', [$stream, '/#\s*$/', 0.06, false, true]),
                'hioso' => $this->invoke(new HiosoCliWriteService, 'readUntil', [$stream, '/#\s*$/', 0.06, true]),
            };
            $this->assertStringEndsWith('OLT#', $output);
            $this->assertStringContainsString('y', ReliabilityCliStream::$written);
        } finally {
            fclose($stream);
        }
    }

    public function test_zte_and_cdata_pagers_still_continue(): void
    {
        foreach (['zte', 'cdata'] as $family) {
            ReliabilityCliStream::$chunks = ['output --More--'];
            ReliabilityCliStream::$written = '';
            ReliabilityCliStream::$afterReply = "remaining output\r\nOLT#";
            $stream = fopen('reliability-cli://session', 'r+');
            try {
                $output = $family === 'zte'
                    ? $this->read($family, $stream)
                    : $this->invoke(new CDataCliWriteService, 'cliReadUntil', [$stream, '/#\s*$/', 0.06, true]);
                $this->assertStringEndsWith('OLT#', $output);
                $this->assertSame($family === 'zte' ? "\n" : ' ', ReliabilityCliStream::$written);
            } finally {
                fclose($stream);
            }
        }
    }

    public function test_cdata_reader_strips_and_negotiates_telnet_iac_bytes(): void
    {
        ReliabilityCliStream::$chunks = ["\xFF\xFD\x03\xFF\xFB\x01User ", 'name:'];
        ReliabilityCliStream::$written = '';
        $stream = fopen('reliability-cli://session', 'r+');
        try {
            $output = $this->invoke(new CDataCliWriteService, 'cliReadUntil', [$stream, '/(user ?name|login|username)\s*:\s*$/i', 0.06]);
            $this->assertSame('User name:', $output);
            $this->assertSame("\xFF\xFB\x03\xFF\xFD\x01", ReliabilityCliStream::$written);
        } finally {
            fclose($stream);
        }
    }

    public function test_cdata_enter_or_fail_throws_when_interface_submode_rejected(): void
    {
        ReliabilityCliStream::$chunks = [];
        ReliabilityCliStream::$afterReply = "Error: Incorrect F/S parameters [0/0]!\r\nOLT(config)#";
        $stream = fopen('reliability-cli://session', 'r+');
        try {
            $this->expectException(RuntimeException::class);
            $this->invoke(new CDataCliWriteService, 'cliEnterOrFail', [$stream, 'interface gpon 0/0', 0.06]);
        } finally {
            fclose($stream);
        }
    }
}
