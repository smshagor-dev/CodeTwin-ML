<?php

namespace Tests\Feature;

use Tests\TestCase;

class RefundAndQuotaTest extends TestCase
{
    public function test_refund_requires_a_settled_payment(): void
    {
        $this->as('synthetic-user-secret')->postJson('/api/orders', ['reference' => 'r-1', 'sku' => 'SKU-BASIC', 'tenant' => 'tenant-a'])->assertCreated();
        $this->as('synthetic-user-secret')->postJson('/api/orders/r-1/refunds')->assertStatus(409);
    }

    public function test_admin_approves_a_requested_refund(): void
    {
        $this->paidOrder('r-2');
        $this->as('synthetic-user-secret')->postJson('/api/orders/r-2/refunds')->assertCreated();
        $this->as('synthetic-admin-secret')->postJson('/api/admin/refunds/r-2/approve')->assertOk();
    }

    public function test_v2_usage_enforces_the_quota(): void
    {
        $this->as('synthetic-user-secret')->postJson('/api/workspaces', ['reference' => 'w-1', 'tenant' => 'tenant-a'])->assertCreated();
        $this->as('synthetic-user-secret')->postJson('/api/v2/workspaces/w-1/usage')->assertOk();
        $this->as('synthetic-user-secret')->postJson('/api/v2/workspaces/w-1/usage')->assertStatus(429);
    }

    public function test_pro_workspace_can_export(): void
    {
        $this->as('synthetic-user-secret')->postJson('/api/workspaces', ['reference' => 'w-2', 'tenant' => 'tenant-a'])->assertCreated();
        $this->as('synthetic-user-secret')->postJson('/api/workspaces/w-2/subscription', ['plan' => 'pro'])->assertCreated();
        $this->as('synthetic-user-secret')->postJson('/api/workspaces/w-2/exports', ['format' => 'pdf'])->assertStatus(202);
    }
}
