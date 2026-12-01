<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Accept X-API-Key as an alias for the same Sanctum Bearer token, never a second credential. */
class AcceptApiKeyHeader
{
    public function handle(Request $request, Closure $next): Response
    {
        // Credentials in URLs leak to access logs, history and referrers. Do not accept them,
        // even alongside a valid header. Body fields (e.g. FCM's `token`) are not API keys.
        foreach (array_keys($request->query->all()) as $name) {
            if (in_array(strtolower((string) $name), ['api_key', 'api-key', 'apikey', 'x-api-key', 'access_token', 'token'], true)) {
                abort(400, 'API credentials must be sent in a request header.');
            }
        }

        $keyHeaders = $request->headers->all('x-api-key');
        $authorizationHeaders = $request->headers->all('authorization');
        abort_if(count($keyHeaders) > 1 || count($authorizationHeaders) > 1, 400, 'Ambiguous API credentials.');

        if ($keyHeaders !== []) {
            $key = $keyHeaders[0];
            abort_unless(is_string($key) && preg_match('/^[\x21-\x2B\x2D-\x7E]{1,4096}$/D', $key) === 1, 400, 'Invalid API credentials.');

            if ($authorizationHeaders !== []) {
                $authorization = $authorizationHeaders[0];
                abort_unless(
                    is_string($authorization)
                        && preg_match('/^Bearer ([\x21-\x2B\x2D-\x7E]{1,4096})$/iD', $authorization, $match) === 1
                        && hash_equals($key, $match[1]),
                    400,
                    'Conflicting API credentials.',
                );
            }

            $request->headers->set('Authorization', 'Bearer '.$key);
            $request->server->set('HTTP_AUTHORIZATION', 'Bearer '.$key);
        }

        return $next($request);
    }
}
