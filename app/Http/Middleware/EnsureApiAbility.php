<?php

namespace App\Http\Middleware;

use App\Support\ApiAbilities;
use Closure;
use Illuminate\Http\Request;
use Laravel\Sanctum\TransientToken;
use Symfony\Component\HttpFoundation\Response;

/**
 * Menegakkan izin (ability) token Sanctum sebelum route-model binding.
 *
 * - Sesi first-party ({@see TransientToken}) dan `actingAs($user, 'sanctum')`
 *   tanpa token mempertahankan perilaku penuh sesuai role + PartnerOltScope.
 * - Token penuh (`['*']`) lolos di semua rute.
 * - Token terbatas wajib membawa penanda cakupan OLT sah (`olt-scope:all` atau
 *   `olt-scope:restricted`) dan seluruh izin yang disyaratkan rute; selain itu 403.
 */
class EnsureApiAbility
{
    public function handle(Request $request, Closure $next, string ...$abilities): Response
    {
        // The API-group instance is the default-deny boundary for future routes too. Only
        // explicit `api.ability:<permission>` declarations opt a route into restricted keys.
        if ($abilities === []) {
            if ($request->routeIs('api.me', 'api.auth.logout', 'api.auth.login')) {
                return $next($request);
            }

            foreach ($request->route()?->gatherMiddleware() ?? [] as $middleware) {
                foreach (['api.ability:', self::class.':'] as $prefix) {
                    if (is_string($middleware) && str_starts_with($middleware, $prefix)) {
                        $abilities = [...$abilities, ...explode(',', substr($middleware, strlen($prefix)))];
                    }
                }
            }

            $abilities = $abilities ?: [ApiAbilities::WILDCARD];
        }

        $user = $request->user();
        if (! $user) {
            if (! $request->headers->has('Authorization')) {
                // Preserve genuinely unauthenticated public login/status requests.
                return $next($request);
            }

            // A credential on a public route must not bypass its wildcard-only default.
            // Resolve this guard without changing the default guard/public aggregate context.
            $user = $request->user('sanctum');
            abort_unless($user !== null, 401);
        }

        // Demo stays read-only on API routes that carry BlockDemoWrites, answered before
        // route-model binding so a demo key cannot probe which real OLT ids exist.
        if (method_exists($user, 'isDemo') && $user->isDemo()
            && ! in_array($request->method(), ['GET', 'HEAD', 'OPTIONS'], true)
            && ! $request->routeIs('api.auth.logout')
            && in_array(BlockDemoWrites::class, $request->route()?->gatherMiddleware() ?? [], true)) {
            abort(403, 'Mode demo bersifat read-only.');
        }

        $token = $user->currentAccessToken();
        if ($token === null || $token instanceof TransientToken) {
            return $next($request);
        }

        if (! ApiAbilities::hasValidScope($token)) {
            abort(403, __('common.page_forbidden'));
        }

        foreach ($abilities as $ability) {
            if (! ApiAbilities::allows($token, $ability)) {
                abort(403, __('common.page_forbidden'));
            }
        }

        return $next($request);
    }
}
