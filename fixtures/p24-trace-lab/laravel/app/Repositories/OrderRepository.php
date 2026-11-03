<?php

namespace App\Repositories;

use App\Models\Order;

class OrderRepository
{
    public function updateLabel(string $orderId, string $label): void
    {
        // Deliberate defect: the write is keyed only by id on a tenant-scoped table.
        Order::where('id', $orderId)->update(['label' => $label]);
    }
}
