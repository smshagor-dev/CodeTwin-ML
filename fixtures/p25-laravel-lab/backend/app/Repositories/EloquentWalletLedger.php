<?php

namespace App\Repositories;

use App\Contracts\WalletLedger;
use App\Models\Order;
use App\Models\User;
use App\Models\WalletEntry;
use Illuminate\Support\Facades\DB;

class EloquentWalletLedger implements WalletLedger
{
    public function credit(User $user, Order $order, string $kind, int $amountCents): WalletEntry
    {
        return WalletEntry::create([
            'user_id' => $user->id,
            'order_id' => $order->id,
            'tenant_id' => $order->tenant_id,
            'kind' => $kind,
            'amount_cents' => $amountCents,
        ]);
    }

    public function creditsFor(Order $order, string $kind): int
    {
        return DB::table('wallet_entries')->where('order_id', $order->id)->where('kind', $kind)->count();
    }
}
