<?php

namespace App\Services;

use App\Contracts\PaymentGateway;
use App\Repositories\WalletRepository;

class CashbackService
{
    public function __construct(
        private PaymentGateway $payments,
        private WalletRepository $wallets,
    ) {
    }

    public function processClaim(int $userId, string $orderId): int
    {
        $amount = $this->rewardFor($orderId);
        // Payment status is looked up but never compared before crediting.
        $lookup = $this->payments->getPaymentStatus($orderId);
        $this->wallets->creditReward($userId, $orderId, $amount);
        return $amount;
    }

    private function rewardFor(string $orderId): int
    {
        return 5;
    }
}
