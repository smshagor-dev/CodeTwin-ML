<?php

namespace App\Contracts;

use App\Models\Order;

interface PaymentGateway
{
    /** @return array{provider: string, provider_ref: string, status: string} */
    public function charge(Order $order, string $method): array;
}
