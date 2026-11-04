<?php

namespace App\Contracts;

use App\Models\Order;
use App\Models\User;
use App\Models\WalletEntry;

interface WalletLedger
{
    public function credit(User $user, Order $order, string $kind, int $amountCents): WalletEntry;

    public function creditsFor(Order $order, string $kind): int;
}
