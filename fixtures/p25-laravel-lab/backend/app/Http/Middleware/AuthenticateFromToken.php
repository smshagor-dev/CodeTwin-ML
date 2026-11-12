<?php

namespace App\Http\Middleware;

use App\Models\ApiToken;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

/** Resolves the caller from a bearer token or the frontend's session cookie, if valid. */
class AuthenticateFromToken
{
    public function handle(Request $request, Closure $next): Response
    {
        $token = $request->bearerToken() ?? $request->cookie('ct_session');
        if (is_string($token) && $token !== '') {
            $record = ApiToken::where('token_hash', hash('sha256', $token))->first();
            if ($record && ($record->expires_at === null || $record->expires_at->isFuture())) {
                Auth::setUser($record->user);
            }
        }

        return $next($request);
    }
}
