<?php

use App\Http\Controllers\Admin\RefundApprovalController;
use App\Http\Controllers\Admin\RevenueReportController;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\CashbackController;
use App\Http\Controllers\ExportController;
use App\Http\Controllers\Lab\LabStateController;
use App\Http\Controllers\Legacy\LegacyUsageController;
use App\Http\Controllers\Legacy\UserDirectoryController;
use App\Http\Controllers\OrderController;
use App\Http\Controllers\PaymentController;
use App\Http\Controllers\RefundController;
use App\Http\Controllers\SubscriptionController;
use App\Http\Controllers\UsageController;
use App\Http\Controllers\WorkspaceController;
use Illuminate\Support\Facades\Route;

Route::post('/login', [AuthController::class, 'login']);

Route::middleware('auth.token')->group(function () {
    Route::get('/me', [AuthController::class, 'me']);
    Route::get('/orders', [OrderController::class, 'index']);
    Route::post('/orders', [OrderController::class, 'store']);
    Route::get('/orders/{reference}', [OrderController::class, 'show']);
    Route::patch('/orders/{reference}/note', [OrderController::class, 'updateNote']);
    Route::post('/orders/{reference}/cancel', [OrderController::class, 'cancel']);
    Route::post('/orders/{reference}/pay', [PaymentController::class, 'pay']);
    Route::post('/orders/{reference}/cashback', [CashbackController::class, 'store']);
    Route::post('/orders/{reference}/refunds', [RefundController::class, 'store']);

    Route::post('/workspaces', [WorkspaceController::class, 'store']);
    Route::get('/workspaces/{reference}', [WorkspaceController::class, 'show']);
    Route::post('/workspaces/{reference}/subscription', [SubscriptionController::class, 'store']);
    Route::post('/workspaces/{reference}/exports', [ExportController::class, 'store']);
    Route::post('/v2/workspaces/{reference}/usage', [UsageController::class, 'store']);

    Route::prefix('admin')->middleware('role:admin')->group(function () {
        Route::get('/reports/revenue', [RevenueReportController::class, 'show']);
    });

    // Deliberate defects (isolated lab only): privileged and legacy endpoints registered
    // outside the admin role group.
    Route::post('/admin/refunds/{reference}/approve', [RefundApprovalController::class, 'approve']);
    Route::get('/legacy/admin/users', [UserDirectoryController::class, 'index']);
    Route::post('/v1/workspaces/{reference}/usage', [LegacyUsageController::class, 'store']);
});

if (config('lab.enabled')) {
    Route::prefix('lab/state')->group(function () {
        Route::get('/orders/{reference}', [LabStateController::class, 'order']);
        Route::get('/workspaces/{reference}', [LabStateController::class, 'workspace']);
    });
}
