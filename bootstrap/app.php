<?php

use App\Http\Middleware\AcceptApiKeyHeader;
use App\Http\Middleware\AuthenticateSession;
use App\Http\Middleware\BlockDemoWrites;
use App\Http\Middleware\ContentSecurityPolicy;
use App\Http\Middleware\EnsureApiAbility;
use App\Http\Middleware\EnsureUserRole;
use App\Http\Middleware\HandleInertiaRequests;
use App\Http\Middleware\MarkOltConfigChanged;
use App\Http\Middleware\SetLocale;
use App\Support\Theme;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Middleware\AddLinkHeadersForPreloadedAssets;
use Illuminate\Routing\Middleware\SubstituteBindings;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        apiPrefix: 'api',
        commands: __DIR__.'/../routes/console.php',
        channels: __DIR__.'/../routes/channels.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        // Proxy tepercaya dibaca dari config/trustedproxy.php (env TRUSTED_PROXIES, bawaan
        // hanya localhost). Dulu `at: '*'`: siapa pun bisa memalsukan X-Forwarded-For
        // sehingga throttle login/olt-refresh dan IP di audit log bisa diakali. Deployment
        // di belakang Cloudflare "Flexible" / load balancer di host lain WAJIB mengisi
        // TRUSTED_PROXIES (lihat .env.example), kalau tidak URL jadi http:// → 419.

        // Cookie preferensi tema sengaja TIDAK dienkripsi: ia ditulis dan dibaca
        // juga oleh JavaScript, dan dibutuhkan server pada render pertama supaya
        // tidak ada kedipan tema. Aman: isinya hanya dark/light/system dan tetap
        // divalidasi App\Support\Theme.
        $middleware->encryptCookies(except: [
            Theme::COOKIE,
        ]);

        // Preserve CLI bytes so validation rejects control characters instead of trimming them away.
        $middleware->trimStrings(except: ['cli_username', 'cli_password']);

        $middleware->web(append: [
            AuthenticateSession::class,
            ContentSecurityPolicy::class,
            SetLocale::class,
            HandleInertiaRequests::class,
            BlockDemoWrites::class,
            AddLinkHeadersForPreloadedAssets::class,
        ]);

        // API bertoken (Sanctum): terima X-API-Key sebelum autentikasi; user demo tetap read-only.
        $middleware->api(
            prepend: [
                AcceptApiKeyHeader::class,
            ],
            append: [
                EnsureApiAbility::class,
                BlockDemoWrites::class,
            ],
        );

        // Urutan prioritas kritis:
        // 1. AcceptApiKeyHeader sebelum auth:sanctum (AuthenticatesRequests) agar X-API-Key terbaca
        //    dan header ganda yang konflik ditolak sebelum guard berjalan.
        // 2. EnsureApiAbility sesudah auth:sanctum & sebelum SubstituteBindings agar token tanpa izin
        //    ditolak 403 sebelum route-model binding {olt}/{odp} dieksekusi (tanpa oracle 404 vs 403).
        //    BlockDemoWrites/EnsureUserRole sengaja TIDAK dipindah: daftar prioritas berlaku global
        //    dan grup `web` bergantung pada binding (DemoScope → 404) sebelum blokir demo.
        $middleware->prependToPriorityList(AuthenticatesRequests::class, AcceptApiKeyHeader::class);
        $middleware->prependToPriorityList(SubstituteBindings::class, EnsureApiAbility::class);

        $middleware->alias([
            'role' => EnsureUserRole::class,
            'api.ability' => EnsureApiAbility::class,
            // Penanda "config OLT diubah, belum di-save" untuk auto save (rute tulis ONU/port).
            'olt.config-changed' => MarkOltConfigChanged::class,
        ]);

        // Telegram posts to the webhook without a CSRF token; the secret token header is the gate.
        // Termasuk webhook per-partner (telegram/webhook/{bot}).
        $middleware->validateCsrfTokens(except: [
            'telegram/webhook',
            'telegram/webhook/*',
        ]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // Permintaan ke /api/* selalu dijawab JSON (bukan redirect/HTML),
        // walau klien lupa mengirim header Accept: application/json.
        $exceptions->shouldRenderJsonWhen(
            fn ($request, $throwable) => $request->is('api/*') || $request->expectsJson(),
        );
    })->create();
