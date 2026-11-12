<?php

namespace App\Repositories;

use App\Contracts\WalletLedger;
use App\Models\Order;
use App\Models\User;
use App\Models\WalletEntry;

/** Dry-run ledger for previews; never bound in the HTTP application. */
class InMemoryWalletLedger implements WalletLedger
{
    private array $entries = [];

    public function credit(User $user, Order $order, string $kind, int $amountCents): WalletEntry
    {
        $entry = new WalletEntry(['user_id' => $user->id, 'order_id' => $order->id, 'kind' => $kind, 'amount_cents' => $amountCents]);
        $this->entries[] = $entry;

        return $entry;
    }

    public function creditsFor(Order $order, string $kind): int
    {
        return count(array_filter($this->entries, fn (WalletEntry $e) => $e->order_id === $order->id && $e->kind === $kind));
    }
}
