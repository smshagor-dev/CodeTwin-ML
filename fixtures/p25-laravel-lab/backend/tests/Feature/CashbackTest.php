<?php

namespace Tests\Feature;

use Tests\TestCase;

class CashbackTest extends TestCase
{
    public function test_settled_order_earns_cashback(): void
    {
        $this->paidOrder('c-1');
        $this->as('synthetic-user-secret')->postJson('/api/orders/c-1/cashback')->assertOk()->assertJsonPath('credited_cents', 500);
    }

    public function test_only_the_buyer_can_claim(): void
    {
        $this->paidOrder('c-2');
        $this->as('synthetic-peer-secret')->postJson('/api/orders/c-2/cashback')->assertStatus(403);
    }
}
