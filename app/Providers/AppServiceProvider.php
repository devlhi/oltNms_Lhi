<?php

namespace App\Providers;

use App\Models\AuditLog;
use App\Models\SnmpOlt;
use App\Support\AuditLogger;
use App\Support\Theme;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\View;
use Illuminate\Support\ServiceProvider;
use Laravel\Sanctum\PersonalAccessToken;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        //
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        $this->bootTheme();

        // Rate limiter untuk grup rute API (dipakai middleware `throttle:api`).
        // 120 request/menit per token (fallback ke user lalu IP bila bukan token).
        RateLimiter::for('api', function (Request $request) {
            $user = $request->user();
            $token = $user?->currentAccessToken();

            $key = match (true) {
                $token instanceof PersonalAccessToken && $token->getKey() !== null => 'token:'.$token->getKey(),
                $user !== null => 'user:'.$user->getAuthIdentifier(),
                default => 'ip:'.$request->ip(),
            };

            return Limit::perMinute(120)->by($key);
        });

        // Rate limiter untuk aksi tulis/CLI live OLT lewat API (dipakai `throttle:olt-cli-write`).
        // Dibatasi per kombinasi OLT + user (30 req/menit) agar trafik satu OLT tak memblokir OLT lain
        // dan rotasi token milik user yang sama tak bisa melampaui batas CLI pada satu perangkat.
        RateLimiter::for('olt-cli-write', function (Request $request) {
            $oltParam = $request->route('olt');
            $oltKey = $oltParam instanceof SnmpOlt
                ? (string) $oltParam->getKey()
                : (is_scalar($oltParam) ? (string) $oltParam : 'global');

            $actorKey = $request->user()?->getAuthIdentifier() !== null
                ? 'user:'.$request->user()->getAuthIdentifier()
                : 'ip:'.$request->ip();

            return Limit::perMinute(30)->by("olt:{$oltKey}|{$actorKey}");
        });

        // Rate limiter untuk aksi refresh/test on-demand yang MAHAL (SNMP walk penuh /
        // sesi telnet sinkron). Tanpa gerbang ini seorang user terautentikasi bisa
        // membanjiri OLT & server (DoS). 30 req/menit per user cukup longgar utk
        // pemakaian manual, tapi menahan hammering skrip. Dipakai `throttle:olt-refresh`.
        RateLimiter::for('olt-refresh', fn (Request $request) => Limit::perMinute(30)
            ->by($request->user()?->id ?: $request->ip()));

        // Prefetch eager seluruh chunk app dinonaktifkan: di landing publik ini
        // mem-prefetch puluhan asset (Dashboard/Auth/Telnet/dll) yang tidak
        // dibutuhkan pengunjung, dan tiap deploy (hash berubah) memicu badai
        // request 503 saat cache CDN masih dingin. Inertia tetap memuat chunk
        // halaman tujuan saat dibuka. Aktifkan lagi bila perlu: Vite::prefetch(concurrency: 3);

        Event::listen(Login::class, function (Login $event) {
            AuditLogger::log(AuditLog::EVENT_LOGIN, null, [], 'Login ke sistem', $event->user);
        });

        Event::listen(Logout::class, function (Logout $event) {
            if ($event->user === null) {
                return;
            }

            AuditLogger::log(AuditLog::EVENT_LOGOUT, null, [], 'Logout dari sistem', $event->user);
        });

        Event::listen(Failed::class, function (Failed $event) {
            AuditLogger::log(
                AuditLog::EVENT_LOGIN_FAILED,
                null,
                ['email' => $event->credentials['email'] ?? null],
                'Percobaan login gagal',
            );
        });
    }

    /**
     * Sediakan tema untuk shell HTML (resources/views/app.blade.php).
     *
     * $kvTheme     — nilai konkret (dark|light) untuk atribut data-theme.
     * $kvThemePref — pilihan mentah (bisa 'system'); dibaca skrip di <head>
     *                untuk membetulkan tema mengikuti setelan OS.
     */
    private function bootTheme(): void
    {
        View::composer('app', function ($view) {
            $request = request();

            $view->with([
                'kvTheme' => Theme::document($request),
                'kvThemePref' => Theme::preference($request),
            ]);
        });
    }
}
