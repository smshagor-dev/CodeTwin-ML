<?php

namespace App\Services;

use App\Repositories\OrderRepository;

class OrderService
{
    public function __construct(private OrderRepository $repository)
    {
    }

    public function rename(string $orderId, string $label): void
    {
        $this->repository->updateLabel($orderId, $label);
    }
}
