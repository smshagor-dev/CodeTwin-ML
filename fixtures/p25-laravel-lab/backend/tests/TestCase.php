<?php

namespace Tests;

use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    use RefreshDatabase;

    protected bool $seed = true;

    /** Boot this copy of the application (the shared vendor tree would infer another base path). */
    public function createApplication()
    {
        $app = require __DIR__.'/../bootstrap/app.php';
        $app->make(Kernel::class)->bootstrap();

        return $app;
    }

    protected function as(string $token): static
    {
        return $this->withHeader('Authorization', 'Bearer '.$token);
    }

    protected function paidOrder(string $reference, string $method = 'sandbox-card'): void
    {
        $this->as('synthetic-user-secret')->postJson('/api/orders', ['reference' => $reference, 'sku' => 'SKU-BASIC', 'tenant' => 'tenant-a'])->assertCreated();
        $this->as('synthetic-user-secret')->postJson("/api/orders/$reference/pay", ['method' => $method])->assertOk();
    }
}
