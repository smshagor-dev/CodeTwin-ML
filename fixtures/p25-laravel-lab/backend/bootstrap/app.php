<?php

use App\Http\Middleware\AuthenticateFromToken;
use App\Http\Middleware\EnsureRole;
use App\Http\Middleware\RecordExecutionWindow;
use App\Http\Middleware\RecordRuntimeTrace;
use App\Http\Middleware\RequireAuthentication;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        api: __DIR__.'/../routes/api.php',
        apiPrefix: 'api',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        // Global: the owned lab's explicit, test-only runtime tracing adapter.
        $middleware->append(RecordRuntimeTrace::class);
        // Test-only execution windows that let CodeTwin verify parallel execution.
        $middleware->append(RecordExecutionWindow::class);
        // Every API request resolves an identity; routes decide whether one is required.
        $middleware->api(append: [AuthenticateFromToken::class]);
        $middleware->alias([
            'auth.token' => RequireAuthentication::class,
            'role' => EnsureRole::class,
        ]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        $exceptions->shouldRenderJsonWhen(fn () => true);
        $exceptions->render(fn (ModelNotFoundException|NotFoundHttpException $e) => response()->json(['error' => 'not found'], 404));
        $exceptions->render(fn (AuthorizationException|AccessDeniedHttpException $e) => response()->json(['error' => 'forbidden'], 403));
    })->create();
