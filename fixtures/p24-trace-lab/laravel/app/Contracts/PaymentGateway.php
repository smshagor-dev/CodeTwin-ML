<?php

namespace App\Contracts;

interface PaymentGateway
{
    public function getPaymentStatus(string $orderId): string;
}
