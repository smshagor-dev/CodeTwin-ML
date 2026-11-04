<?php

namespace App\Services;

use App\Contracts\WalletLedger;
use App\Exceptions\BusinessRuleViolation;
use App\Models\User;
use App\Models\WalletEntry;
use App\Repositories\OrderRepository;
use App\Repositories\PaymentRepository;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Support\Facades\DB;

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
        // One write transaction: concurrent claims for the same order are serialized.
        return DB::transaction(function () use ($user, $reference) {
            $order = $this->orders->findByReference($reference);
            if ($order->user_id !== $user->id) {
                throw new AuthorizationException('only the buyer can claim cashback');
            }
            if ($order->status !== 'paid' || ! $this->payments->settledFor($order)) {
                throw new BusinessRuleViolation('cashback requires a settled payment');
            }
            if ($this->ledger->creditsFor($order, 'cashback') > 0) {
                throw new BusinessRuleViolation('cashback was already credited for this order');
            }

            return $this->ledger->credit($user, $order, 'cashback', config('lab.cashback_cents'));
        });
    }
}
