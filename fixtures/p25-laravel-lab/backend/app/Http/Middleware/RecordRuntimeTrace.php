<?php

namespace App\Http\Middleware;

use App\Support\RuntimeTraceRecorder;
use Closure;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpFoundation\Response;

class RecordRuntimeTrace
{
    public function handle(Request $request, Closure $next): Response
    {
        if (! config('lab.enabled') || $request->is('api/lab/*')) {
            return $next($request);
        }
        $queries = [];
        DB::listen(function (QueryExecuted $query) use (&$queries) {
            if (count($queries) < 64) {
                $queries[] = ['sql' => $query->sql, 'site' => RuntimeTraceRecorder::querySite(), 'stack' => RuntimeTraceRecorder::applicationFrames()];
            }
        });
        $started = microtime(true);
        $response = $next($request);
        $route = $request->route();
        RuntimeTraceRecorder::append([
            'version' => 1,
            'method' => $request->method(),
            'path' => '/'.ltrim($request->path(), '/'),
            'route_uri' => $route ? '/'.ltrim($route->uri(), '/') : null,
            'action' => $route?->getActionName(),
            'middleware' => $route ? array_values(Route::gatherRouteMiddleware($route)) : [],
            'status' => $response->getStatusCode(),
            'queries' => $queries,
            'started_ms' => (int) round($started * 1000),
            'duration_ms' => (int) round((microtime(true) - $started) * 1000),
        ]);

        return $response;
    }
}
