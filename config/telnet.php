<?php

return [
    // Bind address for the WebSocket<->telnet proxy daemon (php artisan telnet:proxy).
    // Keep this bound to localhost in production and expose it via an nginx wss route.
    'proxy' => [
        'host' => env('TELNET_PROXY_HOST', '127.0.0.1'),
        'port' => (int) env('TELNET_PROXY_PORT', 6002),
    ],

    // Public WebSocket base URL the browser connects to. In production this is the
    // nginx-proxied wss endpoint (e.g. wss://nms.kusumavision.net/telnet-ws).
    // Leave null in local dev to derive ws://<request-host>:<proxy port>.
    'ws_url' => env('TELNET_PROXY_WS_URL'),

    // Seconds a connection ticket stays valid (time to open the WebSocket).
    // Tiket sekali pakai (App\Support\Telnet\TelnetTicket) — 30 detik cukup untuk
    // browser membuka WebSocket setelah menerima token.
    'ticket_ttl' => (int) env('TELNET_PROXY_TICKET_TTL', 30),

    // Seconds to wait when dialling the OLT telnet port.
    'connect_timeout' => (int) env('TELNET_PROXY_CONNECT_TIMEOUT', 10),

    // Operational & safety limits for the WebSocket<->telnet proxy daemon.
    'handshake_timeout' => (int) env('TELNET_PROXY_HANDSHAKE_TIMEOUT', 10),
    'login_timeout' => (int) env('TELNET_PROXY_LOGIN_TIMEOUT', 20),
    'idle_timeout' => (int) env('TELNET_PROXY_IDLE_TIMEOUT', 1800),
    'max_session_seconds' => (int) env('TELNET_PROXY_MAX_SESSION_SECONDS', 7200),
    'max_connections' => (int) env('TELNET_PROXY_MAX_CONNECTIONS', 32),
    'max_pending_bytes' => (int) env('TELNET_PROXY_MAX_PENDING_BYTES', 16384),
    'max_output_bytes' => (int) env('TELNET_PROXY_MAX_OUTPUT_BYTES', 262144),
    'max_frame_bytes' => (int) env('TELNET_PROXY_MAX_FRAME_BYTES', 65536),
    'close_timeout' => (int) env('TELNET_PROXY_CLOSE_TIMEOUT', 5),

    // Optional extra allowed WebSocket Origin hosts/origins (comma-separated).
    'allowed_origins' => array_values(array_filter(array_map(
        'trim',
        explode(',', (string) env('TELNET_PROXY_ALLOWED_ORIGINS', '')),
    ))),
];
