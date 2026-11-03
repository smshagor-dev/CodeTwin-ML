<?php

namespace App\Repositories;

use Illuminate\Support\Facades\DB;

class WalletRepository
{
    public function creditReward(int $userId, string $orderId, int $amount): void
    {
        DB::table('wallets')
            ->where('user_id', $userId)
            ->increment('balance', $amount);
    }
}
