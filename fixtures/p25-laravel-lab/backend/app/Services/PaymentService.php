<?php

namespace App\Services;

use App\Exceptions\BusinessRuleViolation;
use App\Models\Order;
use App\Models\Payment;
use App\Repositories\OrderRepository;
use App\Repositories\PaymentRepository;
use App\Services\Payments\GatewayManager;
use Illuminate\Support\Facades\DB;

class PaymentService
{
    public function __construct(
        private GatewayManager $gateways,
        private PaymentRepository $payments,
        private OrderRepository $orders,
    ) {
    }

    public function pay(Order $order, string $method): Payment
    {
        if ($order->status !== 'pending') {
            throw new BusinessRuleViolation('order is not awaiting payment');
        }
        $gateway = $this->gateways->for($method);
        $result = $gateway->charge($order, $method);

        return DB::transaction(function () use ($order, $result) {
            $payment = $this->payments->record($order, $result);
            if ($result['status'] === 'settled') {
                $this->orders->markPaid($order);
            }

            return $payment;
        });
    }
}
