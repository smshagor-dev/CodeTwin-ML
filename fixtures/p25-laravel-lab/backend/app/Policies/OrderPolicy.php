<?php

namespace App\Policies;

use App\Models\Order;
use App\Models\User;

class OrderPolicy
{
    public function view(User $user, Order $order): bool
    {
        return $order->tenant_id === $user->tenant_id
            && ($order->user_id === $user->id || $user->isAdmin() || $user->delegate_for === $order->user_id);
    }

    public function update(User $user, Order $order): bool
    {
        return $order->tenant_id === $user->tenant_id && $order->user_id === $user->id;
    }

    public function pay(User $user, Order $order): bool
    {
        return $order->user_id === $user->id;
    }
}
