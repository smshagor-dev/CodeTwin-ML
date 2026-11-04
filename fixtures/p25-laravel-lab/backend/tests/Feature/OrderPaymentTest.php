<?php

namespace Tests\Feature;

use Tests\TestCase;

class OrderPaymentTest extends TestCase
{
    public function test_owner_creates_and_reads_an_order(): void
    {
        $this->as('synthetic-user-secret')->postJson('/api/orders', ['reference' => 'o-1', 'sku' => 'SKU-BASIC', 'tenant' => 'tenant-a'])->assertCreated();
        $this->as('synthetic-user-secret')->getJson('/api/orders/o-1')->assertOk()->assertJsonPath('order.status', 'pending');
    }

    public function test_card_payment_settles_the_order(): void
    {
        $this->paidOrder('o-2');
        $this->as('synthetic-user-secret')->getJson('/api/orders/o-2')->assertJsonPath('order.status', 'paid');
    }

    public function test_pending_payment_does_not_settle(): void
    {
        $this->paidOrder('o-3', 'sandbox-pending');
        $this->as('synthetic-user-secret')->getJson('/api/orders/o-3')->assertJsonPath('order.status', 'pending');
    }

    public function test_requests_without_a_valid_session_are_rejected(): void
    {
        $this->getJson('/api/orders')->assertStatus(401);
        $this->as('synthetic-expired-secret')->getJson('/api/orders')->assertStatus(401);
    }
}
