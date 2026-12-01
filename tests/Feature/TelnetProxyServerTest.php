<?php

namespace Tests\Feature;

use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\Telnet\TelnetProxyServer;
use App\Support\Telnet\TelnetTicket;
use Evenement\EventEmitter;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Ratchet\RFC6455\Messaging\Frame;
use React\EventLoop\LoopInterface;
use React\EventLoop\StreamSelectLoop;
use React\EventLoop\TimerInterface;
use React\Promise\Deferred;
use React\Promise\Promise;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\ConnectorInterface;
use React\Stream\WritableStreamInterface;
use Tests\TestCase;

class TelnetProxyServerTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        config(['app.url' => 'http://127.0.0.1:8000']);
    }

    private function olt(array $overrides = []): SnmpOlt
    {
        return SnmpOlt::create(array_merge([
            'name' => 'C DATA TEST',
            'vendor' => 'C-Data GPON 34592',
            'ip' => '10.10.0.2',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_port' => 23,
            'cli_username' => 'admin',
            'cli_password' => 'cdata-secret',
        ], $overrides));
    }

    private function upgradeRequest(
        string $token,
        ?string $origin = 'http://127.0.0.1:8000',
        string $host = '127.0.0.1:6002',
        string $queryPrefix = 'token=',
    ): string {
        $key = base64_encode(random_bytes(16));
        $headers = [
            "GET /?{$queryPrefix}{$token} HTTP/1.1",
            "Host: {$host}",
            'Upgrade: websocket',
            'Connection: Upgrade',
            "Sec-WebSocket-Key: {$key}",
            'Sec-WebSocket-Version: 13',
        ];
        if ($origin !== null) {
            $headers[] = "Origin: {$origin}";
        }

        return implode("\r\n", $headers)."\r\n\r\n";
    }

    private function maskedWsFrame(string $payload, int $opcode = Frame::OP_BINARY): string
    {
        $frame = new Frame($payload, true, $opcode);
        $frame->maskPayload();

        return $frame->getContents();
    }

    public function test_cdata_fragmented_login_iac_and_interactive_crlf(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->olt();
        $token = TelnetTicket::issue($admin->id, $olt->id);

        $browser = new InMemoryConnection;
        $telnet = new InMemoryConnection;
        $connector = new FakeConnector($telnet);

        $server = new TelnetProxyServer(new StreamSelectLoop, fn () => $connector);
        $server->handleConnection($browser);

        $browser->emitData($this->upgradeRequest($token));
        $this->assertStringContainsString('101 Switching Protocols', $browser->written);
        $this->assertSame('10.10.0.2:23', $connector->lastTarget);

        // Banner containing "Last login:" must NOT trigger stage 0 early.
        $telnet->emitData("\r\nLast login: Mon Nov 30\r\n");
        $this->assertSame('', $telnet->written);

        // Interleaved IAC DO SGA + WILL ECHO and fragmented "User " + "name:"
        $telnet->emitData("\xFF\xFD\x03\xFF\xFB\x01User ");
        $this->assertSame("\xFF\xFB\x03\xFF\xFD\x01", $telnet->written);
        $telnet->written = '';

        $telnet->emitData('name:');
        $this->assertSame("admin\r\n", $telnet->written);
        $telnet->written = '';

        // Fragmented "Pass" + "word: "
        $telnet->emitData('Pass');
        $this->assertSame('', $telnet->written);
        $telnet->emitData('word: ');
        $this->assertSame("cdata-secret\r\n", $telnet->written);
        $telnet->written = '';

        // Interactive input before the shell prompt must be dropped (never queued or sent pre-login).
        $browser->emitData($this->maskedWsFrame("pre-login-cmd\r"));
        $this->assertSame('', $telnet->written);

        // Shell prompt proves auth succeeded (stage 3) without flushing any pre-login bytes.
        $telnet->emitData("\r\nOLT>");
        $this->assertSame('', $telnet->written);

        // Subsequent prompts do not re-send credentials or reject.
        $telnet->emitData('User name:');
        $this->assertSame('', $telnet->written);
        $this->assertFalse($browser->closed);

        // Interactive Enter (CR), split LF, paste, Ctrl+C, arrow keys.
        $browser->emitData($this->maskedWsFrame("show version\r"));
        $browser->emitData($this->maskedWsFrame("\n"));
        $browser->emitData($this->maskedWsFrame("display\nprompt\r\n"));
        $browser->emitData($this->maskedWsFrame("\x03\x1b[A"));

        $this->assertSame("show version\r\ndisplay\r\nprompt\r\n\x03\x1b[A", $telnet->written);
    }

    public function test_zte_preserves_lf_credentials_and_raw_input(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->olt([
            'name' => 'OLT-ZTE',
            'vendor' => 'ZTE C320',
            'ip' => '10.200.10.3',
        ]);
        $token = TelnetTicket::issue($admin->id, $olt->id);

        $browser = new InMemoryConnection;
        $telnet = new InMemoryConnection;
        $server = new TelnetProxyServer(new StreamSelectLoop, fn () => new FakeConnector($telnet));
        $server->handleConnection($browser);

        $browser->emitData($this->upgradeRequest($token));
        $telnet->emitData('Login:');
        $this->assertSame("admin\n", $telnet->written);
        $telnet->written = '';

        $telnet->emitData('Password:');
        $this->assertSame("cdata-secret\n", $telnet->written);
        $telnet->written = '';

        $telnet->emitData("\r\nZXAN#");

        $browser->emitData($this->maskedWsFrame("show card\r"));
        $this->assertSame("show card\r", $telnet->written);
    }

    public function test_rejects_missing_or_foreign_origin_without_consuming_ticket(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->olt();
        $token = TelnetTicket::issue($admin->id, $olt->id);

        foreach ([null, 'https://evil.example', 'http://127.0.0.1:3000', 'https://127.0.0.1:8000', 'http://evil@127.0.0.1:8000'] as $badOrigin) {
            $browser = new InMemoryConnection;
            $connector = new FakeConnector(new InMemoryConnection);
            $server = new TelnetProxyServer(new StreamSelectLoop, fn () => $connector);
            $server->handleConnection($browser);

            $browser->emitData($this->upgradeRequest($token, $badOrigin));
            $this->assertStringContainsString('403 Forbidden', $browser->written);
            $this->assertTrue($browser->closed);
            $this->assertNull($connector->lastTarget);
        }

        // Ticket remained intact because Origin rejection happened first.
        $this->assertNotNull(TelnetTicket::verify($token));

        // Reverse-proxied exact Host:port match (e.g. LAN IP) succeeds.
        $lanBrowser = new InMemoryConnection;
        $serverLan = new TelnetProxyServer(new StreamSelectLoop, fn () => new FakeConnector(new InMemoryConnection));
        $serverLan->handleConnection($lanBrowser);
        $lanBrowser->emitData($this->upgradeRequest($token, 'http://192.168.1.50:8080', '192.168.1.50:8080'));
        $this->assertStringContainsString('101 Switching Protocols', $lanBrowser->written);
    }

    public function test_rejects_ticket_replay_blocked_ip_and_control_char_credentials(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->olt();
        $token = TelnetTicket::issue($admin->id, $olt->id);

        // First handshake consumes ticket.
        $b1 = new InMemoryConnection;
        $server = new TelnetProxyServer(new StreamSelectLoop, fn () => new FakeConnector(new InMemoryConnection));
        $server->handleConnection($b1);
        $b1->emitData($this->upgradeRequest($token));
        $this->assertStringContainsString('101 Switching Protocols', $b1->written);

        // Replay is rejected with 401.
        $b2 = new InMemoryConnection;
        $server->handleConnection($b2);
        $b2->emitData($this->upgradeRequest($token));
        $this->assertStringContainsString('401 Unauthorized', $b2->written);

        // Blocked target (loopback) is rejected with 403.
        $blocked = $this->olt(['ip' => '127.0.0.1', 'name' => 'LOOP']);
        $b3 = new InMemoryConnection;
        $connector3 = new FakeConnector(new InMemoryConnection);
        $server3 = new TelnetProxyServer(new StreamSelectLoop, fn () => $connector3);
        $server3->handleConnection($b3);
        $b3->emitData($this->upgradeRequest(TelnetTicket::issue($admin->id, $blocked->id)));
        $this->assertStringContainsString('403 Forbidden', $b3->written);
        $this->assertNull($connector3->lastTarget);

        // Stored CLI control chars are rejected with 403.
        $badCreds = $this->olt(['ip' => '10.200.10.4', 'cli_username' => "admin\r\n"]);
        $b4 = new InMemoryConnection;
        $connector4 = new FakeConnector(new InMemoryConnection);
        $server4 = new TelnetProxyServer(new StreamSelectLoop, fn () => $connector4);
        $server4->handleConnection($b4);
        $b4->emitData($this->upgradeRequest(TelnetTicket::issue($admin->id, $badCreds->id)));
        $this->assertStringContainsString('403 Forbidden', $b4->written);
        $this->assertNull($connector4->lastTarget);

        // Partner assigned to a global OLT is still rejected at proxy connect time.
        $partner = User::factory()->partner()->create();
        $partner->partnerOlts()->attach($olt->id);
        $b5 = new InMemoryConnection;
        $connector5 = new FakeConnector(new InMemoryConnection);
        $server5 = new TelnetProxyServer(new StreamSelectLoop, fn () => $connector5);
        $server5->handleConnection($b5);
        $b5->emitData($this->upgradeRequest(TelnetTicket::issue($partner->id, $olt->id)));
        $this->assertStringContainsString('403 Forbidden', $b5->written);
        $this->assertNull($connector5->lastTarget);
    }

    public function test_malformed_handshake_and_decryption_exceptions_never_crash_server(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->olt();
        $connector = new FakeConnector(new InMemoryConnection);
        $server = new TelnetProxyServer(new FakeLoop, fn () => $connector);

        // Array query param (?token[]=x) must return 400 instead of throwing ErrorException.
        $bArray = new InMemoryConnection;
        $server->handleConnection($bArray);
        $bArray->emitData($this->upgradeRequest('x', 'http://127.0.0.1:8000', '127.0.0.1:6002', 'token[]='));
        $this->assertStringContainsString('400 Bad Request', $bArray->written);
        $this->assertTrue($bArray->closed);

        // Duplicate Origin header must return 400.
        $key = base64_encode(random_bytes(16));
        $dupRequest = implode("\r\n", [
            'GET /?token=abc HTTP/1.1',
            'Host: 127.0.0.1:6002',
            'Upgrade: websocket',
            'Connection: Upgrade',
            "Sec-WebSocket-Key: {$key}",
            'Sec-WebSocket-Version: 13',
            'Origin: https://evil.example',
            'Origin: http://127.0.0.1:8000',
        ])."\r\n\r\n";
        $bDup = new InMemoryConnection;
        $server->handleConnection($bDup);
        $bDup->emitData($dupRequest);
        $this->assertStringContainsString('400 Bad Request', $bDup->written);
        $this->assertTrue($bDup->closed);

        // Invalid Sec-WebSocket-Key / version / missing Connection: Upgrade must return 400.
        $badKeyReq = implode("\r\n", [
            'GET /?token=abc HTTP/1.1',
            'Host: 127.0.0.1:6002',
            'Upgrade: websocket',
            'Connection: keep-alive',
            'Sec-WebSocket-Key: not-16-bytes',
            'Sec-WebSocket-Version: 12',
            'Origin: http://127.0.0.1:8000',
        ])."\r\n\r\n";
        $bBadWs = new InMemoryConnection;
        $server->handleConnection($bBadWs);
        $bBadWs->emitData($badKeyReq);
        $this->assertStringContainsString('400 Bad Request', $bBadWs->written);
        $this->assertTrue($bBadWs->closed);

        // Corrupt encrypted password (DecryptException) must close cleanly without crashing loop.
        $corrupt = $this->olt(['ip' => '10.200.10.9']);
        DB::table('snmp_olts')->where('id', $corrupt->id)->update(['cli_password' => 'not-valid-ciphertext']);
        $bCorrupt = new InMemoryConnection;
        $server->handleConnection($bCorrupt);
        $bCorrupt->emitData($this->upgradeRequest(TelnetTicket::issue($admin->id, $corrupt->id)));
        $this->assertStringContainsString('400 Bad Request', $bCorrupt->written);
        $this->assertTrue($bCorrupt->closed);

        // Server remains healthy for the next valid session.
        $bValid = new InMemoryConnection;
        $server->handleConnection($bValid);
        $bValid->emitData($this->upgradeRequest(TelnetTicket::issue($admin->id, $olt->id)));
        $this->assertStringContainsString('101 Switching Protocols', $bValid->written);
    }

    public function test_enforces_connection_cap_pending_buffer_limit_and_dial_cancellation(): void
    {
        config(['telnet.max_connections' => 1, 'telnet.max_pending_bytes' => 16]);

        $admin = User::factory()->admin()->create();
        $olt = $this->olt();
        $cancelled = false;
        $deferred = new Deferred(function () use (&$cancelled): void {
            $cancelled = true;
        });
        $connector = new PendingConnector($deferred->promise());
        $server = new TelnetProxyServer(new FakeLoop, fn () => $connector);

        $b1 = new InMemoryConnection;
        $server->handleConnection($b1);

        // Second connection rejected while first active.
        $b2 = new InMemoryConnection;
        $server->handleConnection($b2);
        $this->assertStringContainsString('503 Service Unavailable', $b2->written);

        $b1->emitData($this->upgradeRequest(TelnetTicket::issue($admin->id, $olt->id)));
        $this->assertStringContainsString('101 Switching Protocols', $b1->written);

        // Closing browser mid-dial must immediately cancel the pending connect promise.
        $b1->close();
        $this->assertTrue($b1->closed);
        $this->assertTrue($cancelled);

        // Late dial resolution after browser closed must immediately close telnet socket.
        $lateTelnet = new InMemoryConnection;
        $deferred->resolve($lateTelnet);
        $this->assertTrue($lateTelnet->closed);
        $this->assertSame('', $lateTelnet->written);
    }

    public function test_bidirectional_backpressure_drain_and_stalled_close_slot_retention(): void
    {
        config([
            'telnet.max_connections' => 1,
            'telnet.max_output_bytes' => 65536,
            'telnet.close_timeout' => 5,
        ]);

        $loop = new FakeLoop;
        $admin = User::factory()->admin()->create();
        $olt = $this->olt();
        $browser = new InMemoryConnection;
        $telnet = new InMemoryConnection;
        $server = new TelnetProxyServer($loop, fn () => new FakeConnector($telnet));

        $server->handleConnection($browser);
        $browser->emitData($this->upgradeRequest(TelnetTicket::issue($admin->id, $olt->id)));

        // Complete login to stage 3.
        $telnet->emitData('User name:');
        $telnet->emitData('Password:');
        $telnet->emitData("\r\nOLT#");
        $browser->written = '';
        $telnet->written = '';

        // Browser backpressure pauses OLT socket and queues remainder until drain.
        $browser->writeResult = false;
        $telnet->emitData(str_repeat('X', 5000));
        $this->assertTrue($telnet->paused);
        $this->assertSame(4096, strlen($browser->written));

        $browser->writeResult = true;
        $browser->emit('drain');
        $this->assertFalse($telnet->paused);
        $this->assertGreaterThan(5000, strlen($browser->written));

        // Telnet backpressure pauses browser socket until telnet drains.
        $telnet->writeResult = false;
        $browser->emitData($this->maskedWsFrame(str_repeat('Y', 5000)));
        $this->assertTrue($browser->paused);
        $this->assertSame(4096, strlen($telnet->written));

        $telnet->writeResult = true;
        $telnet->emit('drain');
        $this->assertFalse($browser->paused);
        $this->assertSame(5000, strlen($telnet->written));

        // Stalled browser during end() holds the active slot until forced close deadline fires.
        $browser->deferCloseOnEnd = true;
        $telnet->close();
        $this->assertFalse($browser->closed);

        $blockedExtra = new InMemoryConnection;
        $server->handleConnection($blockedExtra);
        $this->assertStringContainsString('503 Service Unavailable', $blockedExtra->written);

        $loop->fireAllTimers();
        $this->assertTrue($browser->closed);

        // Slot is freed only after actual close.
        $next = new InMemoryConnection;
        $server->handleConnection($next);
        $this->assertStringNotContainsString('503 Service Unavailable', $next->written);
    }

    public function test_post_password_login_timeout_and_repeated_auth_prompt_rejection(): void
    {
        config(['telnet.login_timeout' => 20]);

        $loop = new FakeLoop;
        $admin = User::factory()->admin()->create();
        $olt = $this->olt();

        // Case 1: OLT hangs silently after password (stage 2) -> loginTimer still fires.
        $b1 = new InMemoryConnection;
        $t1 = new InMemoryConnection;
        $s1 = new TelnetProxyServer($loop, fn () => new FakeConnector($t1));
        $s1->handleConnection($b1);
        $b1->emitData($this->upgradeRequest(TelnetTicket::issue($admin->id, $olt->id)));
        $t1->emitData('User name:');
        $t1->emitData('Password:');
        $b1->written = '';

        $loop->fireTimersWithDelay(20);
        $this->assertStringContainsString('login timed out before a command prompt', $b1->written);
        $this->assertTrue($b1->closed);

        // Case 2: OLT rejects credentials with another Username prompt -> fail fast, no re-send.
        $loop2 = new FakeLoop;
        $b2 = new InMemoryConnection;
        $t2 = new InMemoryConnection;
        $s2 = new TelnetProxyServer($loop2, fn () => new FakeConnector($t2));
        $s2->handleConnection($b2);
        $b2->emitData($this->upgradeRequest(TelnetTicket::issue($admin->id, $olt->id)));
        $t2->emitData('User name:');
        $t2->emitData('Password:');
        $t2->written = '';
        $b2->written = '';

        $t2->emitData("\r\nAuthentication failed\r\nUser name:");
        $this->assertSame('', $t2->written);
        $this->assertStringContainsString('login rejected', $b2->written);
        $this->assertTrue($b2->closed);
    }
}

final class InMemoryConnection extends EventEmitter implements ConnectionInterface
{
    public string $written = '';

    public bool $closed = false;

    public bool $paused = false;

    public bool $writeResult = true;

    public bool $deferCloseOnEnd = false;

    public function emitData(string $data): void
    {
        $this->emit('data', [$data]);
    }

    public function getRemoteAddress(): ?string
    {
        return 'tcp://127.0.0.1:55555';
    }

    public function getLocalAddress(): ?string
    {
        return 'tcp://127.0.0.1:6002';
    }

    public function isReadable(): bool
    {
        return ! $this->closed;
    }

    public function isWritable(): bool
    {
        return ! $this->closed;
    }

    public function pause(): void
    {
        $this->paused = true;
    }

    public function resume(): void
    {
        $this->paused = false;
    }

    public function pipe(WritableStreamInterface $dest, array $options = []): WritableStreamInterface
    {
        return $dest;
    }

    public function write($data): bool
    {
        if (! $this->closed) {
            $this->written .= (string) $data;
        }

        return $this->writeResult && ! $this->closed;
    }

    public function end($data = null): void
    {
        if ($data !== null) {
            $this->write($data);
        }
        if (! $this->deferCloseOnEnd) {
            $this->close();
        }
    }

    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;
        $this->emit('close');
    }
}

final class FakeConnector implements ConnectorInterface
{
    public ?string $lastTarget = null;

    public function __construct(private readonly ConnectionInterface $connection) {}

    public function connect($uri): PromiseInterface
    {
        $this->lastTarget = (string) $uri;

        return \React\Promise\resolve($this->connection);
    }
}

final class PendingConnector implements ConnectorInterface
{
    public function __construct(private readonly Promise $promise) {}

    public function connect($uri): PromiseInterface
    {
        return $this->promise;
    }
}

final class FakeTimer implements TimerInterface
{
    public bool $active = true;

    public function __construct(
        public readonly float|int $interval,
        public readonly mixed $callback,
    ) {}

    public function getInterval(): float
    {
        return (float) $this->interval;
    }

    public function getCallback(): callable
    {
        return $this->callback;
    }

    public function isPeriodic(): bool
    {
        return false;
    }

    public function cancel(): void
    {
        $this->active = false;
    }
}

final class FakeLoop implements LoopInterface
{
    /** @var list<FakeTimer> */
    public array $timers = [];

    public function addReadStream($stream, $listener): void {}

    public function addWriteStream($stream, $listener): void {}

    public function removeReadStream($stream): void {}

    public function removeWriteStream($stream): void {}

    public function addTimer($interval, $callback): TimerInterface
    {
        $timer = new FakeTimer($interval, $callback);
        $this->timers[] = $timer;

        return $timer;
    }

    public function addPeriodicTimer($interval, $callback): TimerInterface
    {
        return $this->addTimer($interval, $callback);
    }

    public function cancelTimer(TimerInterface $timer): void
    {
        if ($timer instanceof FakeTimer) {
            $timer->cancel();
        }
    }

    public function futureTick($listener): void
    {
        $listener();
    }

    public function addSignal($signal, $listener): void {}

    public function removeSignal($signal, $listener): void {}

    public function run(): void {}

    public function stop(): void {}

    public function fireTimersWithDelay(float|int $interval): void
    {
        foreach ($this->timers as $timer) {
            if ($timer->active && (float) $timer->interval === (float) $interval) {
                $timer->active = false;
                ($timer->callback)($timer);
            }
        }
    }

    public function fireAllTimers(): void
    {
        foreach ($this->timers as $timer) {
            if ($timer->active) {
                $timer->active = false;
                ($timer->callback)($timer);
            }
        }
    }
}
