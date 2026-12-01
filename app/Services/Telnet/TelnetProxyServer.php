<?php

namespace App\Services\Telnet;

use App\Models\SnmpOlt;
use App\Models\User;
use App\Support\CliCredentials;
use App\Support\Locale;
use App\Support\OltTargetGuard;
use App\Support\SmartOltSupport;
use App\Support\Telnet\TelnetIacFilter;
use App\Support\Telnet\TelnetLineEnding;
use App\Support\Telnet\TelnetTicket;
use Closure;
use Illuminate\Support\Facades\Log;
use Ratchet\RFC6455\Messaging\CloseFrameChecker;
use Ratchet\RFC6455\Messaging\Frame;
use Ratchet\RFC6455\Messaging\FrameInterface;
use Ratchet\RFC6455\Messaging\MessageBuffer;
use Ratchet\RFC6455\Messaging\MessageInterface;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use React\Socket\SocketServer;

/** Browser WebSocket <-> stored OLT telnet, with bounded per-session state. */
class TelnetProxyServer
{
    private const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

    private const MAX_HEADER_BYTES = 8192;

    private const LOGIN_BUFFER_BYTES = 512;

    private LoopInterface $loop;

    /** @var Closure(): ConnectorInterface */
    private Closure $connectorFactory;

    private int $activeConnections = 0;

    /** @param (Closure(): ConnectorInterface)|null $connectorFactory */
    public function __construct(?LoopInterface $loop = null, ?Closure $connectorFactory = null)
    {
        $this->loop = $loop ?? Loop::get();
        $this->connectorFactory = $connectorFactory ?? fn (): ConnectorInterface => new Connector([
            'timeout' => max(1, (int) config('telnet.connect_timeout', 10)),
        ], $this->loop);
    }

    public function run(string $host, int $port): void
    {
        $socket = new SocketServer("{$host}:{$port}", [], $this->loop);
        $socket->on('connection', fn (ConnectionInterface $conn) => $this->handleConnection($conn));
        $socket->on('error', fn () => Log::warning('telnet-proxy listener error'));
        $this->loop->run();
    }

    public function handleConnection(ConnectionInterface $conn): void
    {
        if ($this->activeConnections >= max(1, (int) config('telnet.max_connections', 32))) {
            // No graceful flush for rejected excess sockets: do not retain uncounted slow readers.
            $conn->write("HTTP/1.1 503 Service Unavailable\r\n\r\n");
            $conn->close();

            return;
        }

        $this->activeConnections++;
        $ctx = (object) [
            'handshaked' => false,
            'closed' => false,
            'released' => false,
            'headerBuf' => '',
            'msgBuffer' => null,
            'telnet' => null,
            'dialPromise' => null,
            'browserQueue' => '',
            'telnetQueue' => '',
            'browserBlocked' => false,
            'telnetBlocked' => false,
            'iac' => new TelnetIacFilter,
            'lineEnding' => null,
            'eol' => "\n",
            'loginStage' => 0, // 0=username, 1=password, 2=await shell, 3=authenticated prompt
            'loginBuf' => '',
            'username' => '',
            'password' => '',
            'locale' => null,
            'handshakeTimer' => null,
            'loginTimer' => null,
            'idleTimer' => null,
            'sessionTimer' => null,
            'closeTimer' => null,
            'browserDrainTimer' => null,
            'telnetDrainTimer' => null,
        ];

        $conn->on('close', function () use ($conn, $ctx): void {
            if (! $ctx->released) {
                $ctx->released = true;
                $this->activeConnections = max(0, $this->activeConnections - 1);
            }
            $this->closeSession($conn, $ctx);
            $this->cancelTimer($ctx, 'closeTimer');
        });
        $conn->on('error', fn () => $this->closeSession($conn, $ctx));
        $conn->on('drain', fn () => $this->drain($conn, $ctx, 'browser'));

        $ctx->handshakeTimer = $this->loop->addTimer(max(1, (int) config('telnet.handshake_timeout', 10)), function () use ($conn, $ctx): void {
            if (! $ctx->closed && ! $ctx->handshaked) {
                $this->rejectHttp($conn, $ctx, 'HTTP/1.1 408 Request Timeout');
            }
        });

        $conn->on('data', function (string $data) use ($conn, $ctx): void {
            if ($ctx->closed) {
                return;
            }

            try {
                if (! $ctx->handshaked) {
                    $ctx->headerBuf .= $data;
                    $pos = strpos($ctx->headerBuf, "\r\n\r\n");
                    if (($pos === false && strlen($ctx->headerBuf) > self::MAX_HEADER_BYTES)
                        || ($pos !== false && $pos + 4 > self::MAX_HEADER_BYTES)) {
                        $this->rejectHttp($conn, $ctx, 'HTTP/1.1 400 Bad Request');

                        return;
                    }
                    if ($pos !== false) {
                        $header = substr($ctx->headerBuf, 0, $pos);
                        $leftover = substr($ctx->headerBuf, $pos + 4);
                        $ctx->headerBuf = '';
                        $this->completeHandshake($conn, $ctx, $header, $leftover);
                    }
                } else {
                    $ctx->msgBuffer?->onData($data);
                }
            } catch (\Throwable) {
                // No exception text, token, credentials, query string or DB details in output/logs.
                if ($ctx->handshaked) {
                    $this->closeSession($conn, $ctx);
                } else {
                    $this->rejectHttp($conn, $ctx, 'HTTP/1.1 400 Bad Request');
                }
            }
        });
    }

    private function completeHandshake(ConnectionInterface $conn, object $ctx, string $header, string $leftover): void
    {
        $lines = explode("\r\n", $header);
        $requestLine = array_shift($lines) ?? '';
        $headers = [];
        foreach ($lines as $line) {
            if (! preg_match('/^([!#$%&\'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\x00-\x08\x0A-\x1F\x7F]*)$/D', $line, $match)) {
                $this->rejectHttp($conn, $ctx, 'HTTP/1.1 400 Bad Request');

                return;
            }
            $name = strtolower($match[1]);
            // Duplicated critical headers must not silently overwrite an earlier value.
            if (isset($headers[$name])) {
                $this->rejectHttp($conn, $ctx, 'HTTP/1.1 400 Bad Request');

                return;
            }
            $headers[$name] = trim($match[2]);
        }

        $key = $headers['sec-websocket-key'] ?? '';
        $decodedKey = base64_decode($key, true);
        $connection = array_map('strtolower', array_map('trim', explode(',', $headers['connection'] ?? '')));
        if (! preg_match('~^GET (/[^\s#]*) HTTP/1\.1$~D', $requestLine, $match)
            || ($headers['host'] ?? '') === ''
            || strtolower($headers['upgrade'] ?? '') !== 'websocket'
            || ! in_array('upgrade', $connection, true)
            || ($headers['sec-websocket-version'] ?? '') !== '13'
            || $decodedKey === false || strlen($decodedKey) !== 16 || base64_encode($decodedKey) !== $key) {
            $this->rejectHttp($conn, $ctx, 'HTTP/1.1 400 Bad Request');

            return;
        }

        if (! $this->isOriginAllowed($headers['origin'] ?? null, $headers['host'])) {
            $this->rejectHttp($conn, $ctx, 'HTTP/1.1 403 Forbidden');

            return;
        }

        parse_str((string) parse_url($match[1], PHP_URL_QUERY), $query);
        $token = $query['token'] ?? null;
        if (! is_string($token) || $token === '') {
            $this->rejectHttp($conn, $ctx, 'HTTP/1.1 400 Bad Request');

            return;
        }
        $ticket = TelnetTicket::consume($token);
        if ($ticket === null) {
            $this->rejectHttp($conn, $ctx, 'HTTP/1.1 401 Unauthorized');

            return;
        }

        $olt = SnmpOlt::withoutGlobalScopes()->find($ticket['o']);
        if (! $olt || $olt->cli_transport !== 'telnet' || ! $olt->cli_username || ! $olt->cli_password || ! CliCredentials::isSafe($olt)) {
            $this->rejectHttp($conn, $ctx, 'HTTP/1.1 403 Forbidden');

            return;
        }
        $user = User::find($ticket['u']);
        if (! $user || ! $user->canAccessOltSecrets($olt)
            || ($user->isOltScoped() && ! in_array((int) $olt->id, $user->allowedOltIds(), true))
            || ! OltTargetGuard::allows($olt)) {
            $this->rejectHttp($conn, $ctx, 'HTTP/1.1 403 Forbidden');

            return;
        }

        $driver = SmartOltSupport::driverKey($olt, data_get($olt->last_test_result, 'system.sys_descr'), data_get($olt->last_test_result, 'system.sys_object_id'));
        $usesCrlf = SmartOltSupport::isCData($driver) || SmartOltSupport::isHioso($driver);
        $ctx->username = (string) $olt->cli_username;
        $ctx->password = (string) $olt->cli_password;
        $ctx->eol = $usesCrlf ? "\r\n" : "\n";
        $ctx->lineEnding = $usesCrlf ? new TelnetLineEnding : null;
        $ctx->locale = Locale::normalize($user->locale);
        $accept = base64_encode(sha1($key.self::WS_MAGIC, true));
        $ctx->handshaked = true;
        $this->cancelTimer($ctx, 'handshakeTimer');
        $this->queueWrite($conn, $ctx, 'browser', "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {$accept}\r\n\r\n");
        if ($ctx->closed) {
            return;
        }

        $this->armSessionTimers($conn, $ctx);
        $this->setupMessageBuffer($conn, $ctx);
        $this->dialTelnet($conn, $ctx, $olt);
        if ($leftover !== '' && ! $ctx->closed) {
            $ctx->msgBuffer->onData($leftover);
        }
    }

    private function setupMessageBuffer(ConnectionInterface $conn, object $ctx): void
    {
        $maxFrameBytes = max(1024, (int) config('telnet.max_frame_bytes', 65536));
        $ctx->msgBuffer = new MessageBuffer(
            new CloseFrameChecker,
            function (MessageInterface $message) use ($conn, $ctx): void {
                if ($ctx->closed) {
                    return;
                }
                if ($ctx->loginStage < 3 || ! $ctx->telnet) {
                    // Never queue or send interactive browser bytes before a shell prompt confirms login.
                    return;
                }
                $this->resetIdleTimer($conn, $ctx);
                $payload = $message->getPayload();
                if ($ctx->lineEnding instanceof TelnetLineEnding) {
                    $payload = $ctx->lineEnding->feed($payload);
                }
                $this->queueWrite($conn, $ctx, 'telnet', $payload);
            },
            function (FrameInterface $frame) use ($conn, $ctx): void {
                if ($ctx->closed) {
                    return;
                }
                if ($frame->getOpcode() === Frame::OP_CLOSE) {
                    $this->closeSession($conn, $ctx);
                } elseif ($frame->getOpcode() === Frame::OP_PING) {
                    $this->wsSend($conn, $ctx, $frame->getPayload(), Frame::OP_PONG);
                }
            },
            true, null, $maxFrameBytes, $maxFrameBytes,
        );
    }

    private function dialTelnet(ConnectionInterface $conn, object $ctx, SnmpOlt $olt): void
    {
        try {
            $port = $olt->cli_port ?: $olt->defaultCliPort();
            $host = str_contains((string) $olt->ip, ':') ? "[{$olt->ip}]" : (string) $olt->ip;
            $this->wsSend($conn, $ctx, "\r\n".__('olt.proxy_connecting', ['name' => $olt->name, 'target' => "{$host}:{$port}"], $ctx->locale)."\r\n");
            if ($ctx->closed) {
                return;
            }
            $promise = ($this->connectorFactory)()->connect("{$host}:{$port}");
            $ctx->dialPromise = $promise;
            $promise->then(
                function (ConnectionInterface $telnet) use ($conn, $ctx): void {
                    $ctx->dialPromise = null;
                    if ($ctx->closed) {
                        $telnet->close();

                        return;
                    }
                    try {
                        $ctx->telnet = $telnet;
                        $telnet->on('close', fn () => $this->closeSession($conn, $ctx, gracefulEnd: true));
                        $telnet->on('error', fn () => $this->failSession($conn, $ctx, '[proxy] telnet connection failed'));
                        $telnet->on('drain', fn () => $this->drain($conn, $ctx, 'telnet'));
                        $telnet->on('data', function (string $data) use ($conn, $ctx): void {
                            if ($ctx->closed) {
                                return;
                            }
                            try {
                                $this->resetIdleTimer($conn, $ctx);
                                [$clean, $reply] = $ctx->iac->feed($data);
                                $this->queueWrite($conn, $ctx, 'telnet', $reply);
                                if ($clean !== '' && ! $ctx->closed) {
                                    $this->autoLogin($conn, $ctx, $clean);
                                    $this->wsSend($conn, $ctx, $clean);
                                }
                            } catch (\Throwable) {
                                $this->closeSession($conn, $ctx);
                            }
                        });
                        if ($ctx->browserBlocked) {
                            $telnet->pause();
                        }
                        $ctx->loginTimer = $this->loop->addTimer(max(1, (int) config('telnet.login_timeout', 20)), function () use ($conn, $ctx): void {
                            if ($ctx->loginStage < 3 && ! $ctx->closed) {
                                $this->failSession($conn, $ctx, '[proxy] login timed out before a command prompt');
                            }
                        });
                        $this->wsSend($conn, $ctx, "\r\n[proxy] connected; waiting for login\r\n");
                    } catch (\Throwable) {
                        $this->closeSession($conn, $ctx);
                    }
                },
                function (\Throwable $error) use ($conn, $ctx): void {
                    $ctx->dialPromise = null;
                    if (! $ctx->closed) {
                        $this->failSession($conn, $ctx, '[proxy] telnet connection failed');
                    }
                },
            );
        } catch (\Throwable) {
            $this->failSession($conn, $ctx, '[proxy] telnet connection failed');
        }
    }

    private function autoLogin(ConnectionInterface $conn, object $ctx, string $clean): void
    {
        if ($ctx->closed || $ctx->loginStage === 3 || ! $ctx->telnet) {
            return;
        }
        // Match the final line only, not banner text containing "last login".
        $ctx->loginBuf = substr($ctx->loginBuf.$clean, -self::LOGIN_BUFFER_BYTES);
        $tail = preg_replace('/\x1b\[[0-?]*[ -\/]*[@-~]/', '', $ctx->loginBuf) ?? $ctx->loginBuf;
        $usernamePrompt = preg_match('/(?:^|[\r\n])\s*(?:user\s*name|login)\s*:[\s\0]*$/i', $tail) === 1;
        $passwordPrompt = preg_match('/(?:^|[\r\n])\s*(?:password|passwd)\s*:[\s\0]*$/i', $tail) === 1;
        if (($ctx->loginStage > 0 && $usernamePrompt) || ($ctx->loginStage === 2 && $passwordPrompt)) {
            $this->failSession($conn, $ctx, '[proxy] login rejected');

            return;
        }
        if ($ctx->loginStage === 0 && $usernamePrompt) {
            $ctx->loginStage = 1;
            $ctx->loginBuf = '';
            $this->queueWrite($conn, $ctx, 'telnet', $ctx->username.$ctx->eol);
        } elseif ($ctx->loginStage === 1 && $passwordPrompt) {
            $ctx->loginStage = 2;
            $ctx->loginBuf = '';
            $this->queueWrite($conn, $ctx, 'telnet', $ctx->password.$ctx->eol);
            $ctx->username = $ctx->password = '';
        } elseif ($ctx->loginStage === 2 && preg_match('/(?:^|[\r\n])[\w.\/:@()\[\] -]{1,100}[#>][ \t\0]*$/', $tail) === 1) {
            $ctx->loginStage = 3;
            $ctx->loginBuf = '';
            $this->cancelTimer($ctx, 'loginTimer');
        }
    }

    /** Queue only after write(false); a single accepted write is never re-sent. */
    private function queueWrite(ConnectionInterface $conn, object $ctx, string $side, string $data): void
    {
        if ($ctx->closed || $data === '') {
            return;
        }
        $queue = $side.'Queue';
        $limit = max(1024, (int) config($side === 'browser' ? 'telnet.max_output_bytes' : 'telnet.max_pending_bytes', $side === 'browser' ? 262144 : 16384));
        if (strlen($ctx->{$queue}) + strlen($data) > $limit) {
            $this->closeSession($conn, $ctx);

            return;
        }
        $ctx->{$queue} .= $data;
        $this->flushQueue($conn, $ctx, $side);
    }

    private function flushQueue(ConnectionInterface $conn, object $ctx, string $side): void
    {
        $queue = $side.'Queue';
        $blocked = $side.'Blocked';
        $destination = $side === 'browser' ? $conn : $ctx->telnet;
        if ($ctx->closed || $ctx->{$blocked} || ! $destination) {
            return;
        }
        try {
            while ($ctx->{$queue} !== '' && ! $ctx->closed) {
                $chunk = substr($ctx->{$queue}, 0, 4096);
                $ctx->{$queue} = substr($ctx->{$queue}, strlen($chunk));
                if (! $destination->write($chunk)) {
                    if ($ctx->closed) {
                        return;
                    }
                    $ctx->{$blocked} = true;
                    ($side === 'browser' ? $ctx->telnet : $conn)?->pause();
                    $timer = $side.'DrainTimer';
                    $ctx->{$timer} = $this->loop->addTimer(max(1, (int) config('telnet.close_timeout', 5)), fn () => $this->closeSession($conn, $ctx));

                    return;
                }
            }
        } catch (\Throwable) {
            $this->closeSession($conn, $ctx);
        }
    }

    private function drain(ConnectionInterface $conn, object $ctx, string $side): void
    {
        if ($ctx->closed) {
            return;
        }
        $this->cancelTimer($ctx, $side.'DrainTimer');
        $ctx->{$side.'Blocked'} = false;
        $this->flushQueue($conn, $ctx, $side);
        if (! $ctx->closed && ! $ctx->{$side.'Blocked'}) {
            try {
                ($side === 'browser' ? $ctx->telnet : $conn)?->resume();
            } catch (\Throwable) {
                $this->closeSession($conn, $ctx);
            }
        }
    }

    private function isOriginAllowed(?string $origin, ?string $requestHost): bool
    {
        if ($origin === null || $origin === '') {
            return false;
        }
        $parts = parse_url($origin);
        if (! is_array($parts)
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])
            || (isset($parts['path']) && $parts['path'] !== '' && $parts['path'] !== '/')) {
            return false;
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $originHost = $this->normalizeHost((string) ($parts['host'] ?? ''));
        if (! in_array($scheme, ['http', 'https'], true) || $originHost === '') {
            return false;
        }
        $originPort = (int) ($parts['port'] ?? ($scheme === 'https' ? 443 : 80));
        $appParts = parse_url((string) config('app.url', ''));
        if (is_array($appParts) && isset($appParts['host'])) {
            $appScheme = strtolower((string) ($appParts['scheme'] ?? 'http'));
            $appHost = $this->normalizeHost($appParts['host']);
            $appPort = (int) ($appParts['port'] ?? ($appScheme === 'https' ? 443 : 80));
            if ($scheme === $appScheme && $originHost === $appHost && $originPort === $appPort) {
                return true;
            }
        }
        if ($requestHost !== null && $requestHost !== '') {
            [$host, $port] = $this->splitHostPort($requestHost, $scheme === 'https' ? 443 : 80);
            if ($host !== '' && $originHost === $host && $originPort === $port) {
                return true;
            }
        }
        $loopbacks = ['127.0.0.1', 'localhost', '::1'];
        if (isset($appHost, $appPort, $appScheme) && in_array($appHost, $loopbacks, true) && in_array($originHost, $loopbacks, true)
            && $originPort === $appPort && $scheme === $appScheme) {
            return true;
        }
        foreach ((array) config('telnet.allowed_origins', []) as $allowed) {
            $allowed = trim((string) $allowed);
            if ($allowed !== '' && ((str_contains($allowed, '://') && strcasecmp(rtrim($origin, '/'), rtrim($allowed, '/')) === 0)
                || $originHost === $this->normalizeHost($allowed))) {
                return true;
            }
        }

        return false;
    }

    /** @return array{0:string,1:int} */
    private function splitHostPort(string $hostHeader, int $defaultPort): array
    {
        $parts = parse_url('http://'.$hostHeader);
        if (! is_array($parts) || ! isset($parts['host'])
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['path'])
            || isset($parts['query']) || isset($parts['fragment'])) {
            return ['', $defaultPort];
        }

        return [$this->normalizeHost($parts['host']), (int) ($parts['port'] ?? $defaultPort)];
    }

    private function normalizeHost(string $host): string
    {
        return strtolower(trim($host, "[] \t\r\n"));
    }

    private function armSessionTimers(ConnectionInterface $conn, object $ctx): void
    {
        $this->resetIdleTimer($conn, $ctx);
        $ctx->sessionTimer = $this->loop->addTimer(max(60, (int) config('telnet.max_session_seconds', 7200)), fn () => $this->failSession($conn, $ctx, '[proxy] max session duration reached'));
    }

    private function resetIdleTimer(ConnectionInterface $conn, object $ctx): void
    {
        $this->cancelTimer($ctx, 'idleTimer');
        $ctx->idleTimer = $this->loop->addTimer(max(30, (int) config('telnet.idle_timeout', 1800)), fn () => $this->failSession($conn, $ctx, '[proxy] session idle timeout'));
    }

    private function cancelTimer(object $ctx, string $property): void
    {
        if (($ctx->{$property} ?? null) instanceof TimerInterface) {
            $this->loop->cancelTimer($ctx->{$property});
        }
        $ctx->{$property} = null;
    }

    private function failSession(ConnectionInterface $conn, object $ctx, string $message): void
    {
        if (! $ctx->closed) {
            $this->wsSend($conn, $ctx, "\r\n{$message}\r\n");
            $this->closeSession($conn, $ctx, gracefulEnd: true);
        }
    }

    private function rejectHttp(ConnectionInterface $conn, object $ctx, string $statusLine): void
    {
        if (! $ctx->closed) {
            $this->queueWrite($conn, $ctx, 'browser', "{$statusLine}\r\n\r\n");
            $this->closeSession($conn, $ctx, gracefulEnd: true);
        }
    }

    private function closeSession(ConnectionInterface $conn, object $ctx, bool $gracefulEnd = false): void
    {
        if ($ctx->closed) {
            return;
        }
        $ctx->closed = true;
        foreach (['handshakeTimer', 'loginTimer', 'idleTimer', 'sessionTimer', 'browserDrainTimer', 'telnetDrainTimer'] as $timer) {
            $this->cancelTimer($ctx, $timer);
        }
        $promise = $ctx->dialPromise;
        $ctx->dialPromise = null;
        try {
            $promise?->cancel();
        } catch (\Throwable) {
            // A connector cannot prevent session teardown.
        }
        $telnet = $ctx->telnet;
        $ctx->telnet = null;
        $ctx->headerBuf = $ctx->browserQueue = $ctx->telnetQueue = '';
        $ctx->username = $ctx->password = $ctx->loginBuf = '';
        try {
            $telnet?->close();
        } catch (\Throwable) {
            // Continue to close the browser even if a transport cleanup fails.
        }
        if (! $ctx->released) {
            // Keep its active slot until actual close, even if end() waits for a slow reader.
            $ctx->closeTimer = $this->loop->addTimer(max(1, (int) config('telnet.close_timeout', 5)), function () use ($conn, $ctx): void {
                $ctx->closeTimer = null;
                try {
                    $conn->close();
                } finally {
                    if (! $ctx->released) {
                        $ctx->released = true;
                        $this->activeConnections = max(0, $this->activeConnections - 1);
                    }
                }
            });
            try {
                if ($gracefulEnd && ! $ctx->browserBlocked) {
                    $conn->end();
                } else {
                    $conn->close();
                }
            } catch (\Throwable) {
                // The forced-close timer still owns final cleanup and slot release.
            }
        }
    }

    private function wsSend(ConnectionInterface $conn, object $ctx, string $payload, int $opcode = Frame::OP_BINARY): void
    {
        if ($payload !== '' && ! $ctx->closed) {
            $this->queueWrite($conn, $ctx, 'browser', (new Frame($payload, true, $opcode))->getContents());
        }
    }
}
