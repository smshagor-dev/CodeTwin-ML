<?php

use App\Http\Controllers\Admin\RefundAdminController;
use App\Http\Controllers\CashbackController;
use App\Http\Controllers\ExportController;
use App\Http\Controllers\OrderController;
use App\Http\Controllers\WebhookController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::post('/api/cashback/claim', [CashbackController::class, 'claim']);
    Route::put('/api/orders/{order}', [OrderController::class, 'update']);
    Route::post('/api/exports', [ExportController::class, 'create']);
});

// Hidden administrative route: only the bearer middleware guards it.
Route::post('/internal/admin/refunds/{refund}/approve', [RefundAdminController::class, 'approve'])->middleware('auth:sanctum');
Route::post('/api/webhooks/{provider}', [WebhookController::class, 'handle']);
