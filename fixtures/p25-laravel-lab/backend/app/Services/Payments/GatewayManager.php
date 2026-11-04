<?php

namespace App\Services\Payments;

use App\Contracts\PaymentGateway;
use App\Exceptions\BusinessRuleViolation;
use Illuminate\Contracts\Container\Container;

class GatewayManager
{
    public function __construct(private Container $container)
    {
    }

    public function for(string $method): PaymentGateway
    {
        if (! str_starts_with($method, 'sandbox-')) {
            throw new BusinessRuleViolation('only sandbox payment methods exist in the lab', 422);
        }

        return $this->container->make(PaymentGateway::class);
    }
}
