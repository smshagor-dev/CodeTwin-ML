<?php

namespace App\Services\Payments;

use App\Contracts\PaymentGateway;
use App\Models\Order;

/** Mock processor: no network, no real money. `sandbox-pending` stays authorized only. */
class SandboxGateway implements PaymentGateway
{
    public function charge(Order $order, string $method): array
    {
        return [
            'provider' => 'sandbox',
            'provider_ref' => 'sbx_'.$order->reference,
            'status' => $method === 'sandbox-pending' ? 'authorized' : 'settled',
        ];
    }
}
