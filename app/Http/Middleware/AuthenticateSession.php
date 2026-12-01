<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Auth\SessionGuard;
use Illuminate\Session\Middleware\AuthenticateSession as BaseAuthenticateSession;

class AuthenticateSession extends BaseAuthenticateSession
{
    public function handle($request, Closure $next)
    {
        $guard = $this->guard();

        // Token guards have no remember cookie or password-hash session. A previous
        // Sanctum request must not make us call SessionGuard methods on RequestGuard.
        if (! $request->hasSession() || ! $guard instanceof SessionGuard || ! $guard->user()) {
            return $next($request);
        }

        // Always validate the actual browser session, even if Sanctum was selected
        // earlier. Keep upstream hash checks and the password_hash_web key intact.
        $this->auth->shouldUse('web');

        return parent::handle($request, $next);
    }

    protected function guard()
    {
        return $this->auth->guard('web');
    }
}
