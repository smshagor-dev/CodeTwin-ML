<?php

namespace App\Services;

use App\Contracts\WalletLedger;
use App\Models\User;
use App\Models\WalletEntry;
use App\Repositories\OrderRepository;
use App\Repositories\PaymentRepository;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Support\Facades\Log;

class CashbackService
{
    public function __construct(
        private OrderRepository $orders,
        private PaymentRepository $payments,
        private WalletLedger $ledger,
    ) {
    }

    public function claim(User $user, string $reference): WalletEntry
    {
        $order = $this->orders->findByReference($reference);
        if ($order->user_id !== $user->id) {
            throw new AuthorizationException('only the buyer can claim cashback');
        }
        if ($order->status === 'paid') {
            Log::info('cashback claimed for a paid order', ['order' => $order->id]);
        }
        // Deliberate defect: credits without a settled payment and without a prior-credit guard.

        return $this->ledger->credit($user, $order, 'cashback', config('lab.cashback_cents'));
    }
}
