<?php

namespace App\Providers;

use App\Contracts\PaymentGateway;
use App\Contracts\WalletLedger;
use App\Repositories\EloquentWalletLedger;
use App\Services\Payments\SandboxGateway;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->bind(WalletLedger::class, EloquentWalletLedger::class);
        $this->app->singleton(PaymentGateway::class, SandboxGateway::class);
    }
}
