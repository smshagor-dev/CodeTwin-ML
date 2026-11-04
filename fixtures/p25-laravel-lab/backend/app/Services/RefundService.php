<?php

namespace App\Services;

use App\Contracts\WalletLedger;
use App\Exceptions\BusinessRuleViolation;
use App\Models\Order;
use App\Models\User;
use App\Repositories\OrderRepository;
use App\Repositories\PaymentRepository;
use App\Repositories\RefundRepository;
use Illuminate\Support\Facades\DB;

class RefundService
{
    public function __construct(
        private OrderRepository $orders,
        private PaymentRepository $payments,
        private RefundRepository $refunds,
        private WalletLedger $ledger,
    ) {
    }

    public function request(User $user, Order $order): void
    {
        if (! $this->payments->settledFor($order)) {
            throw new BusinessRuleViolation('refunds require a settled payment');
        }
        if ($this->refunds->hasAny($order)) {
            throw new BusinessRuleViolation('a refund was already requested');
        }
        $this->refunds->open($order, $user);
    }

    public function approve(User $approver, string $reference): void
    {
        $order = $this->orders->findByReference($reference);
        $refund = $this->refunds->pendingFor($order);
        // Deliberate defect: no role or tenant check here; the route is outside the admin group.
        DB::transaction(function () use ($refund, $approver, $order) {
            $this->refunds->approve($refund, $approver);
            $this->ledger->credit($order->user()->firstOrFail(), $order, 'refund', $order->amount_cents);
        });
    }
}
