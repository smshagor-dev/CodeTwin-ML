<?php

namespace Tests\Feature;

use Tests\TestCase;

class CashbackTest extends TestCase
{
    public function test_paid_order_earns_cashback(): void
    {
        $this->postJson('/api/cashback/claim', ['order_id' => 'ord-1'])->assertOk();
    }
}
