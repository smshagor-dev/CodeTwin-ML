<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Test-only (APP_ENV=lab): reports when this worker received the request and when the
 * response left, in wall-clock microseconds, plus the worker's process ID. CodeTwin uses it
 * to prove that a concurrency round really executed in parallel.
 */
class RecordExecutionWindow
{
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        if (config('lab.enabled')) {
            $start = (int) round(($_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true)) * 1e6);
            $response->headers->set('X-Lab-Execution', sprintf('%d;%d;%d', $start, (int) round(microtime(true) * 1e6), getmypid()));
        }

        return $response;
    }
}
