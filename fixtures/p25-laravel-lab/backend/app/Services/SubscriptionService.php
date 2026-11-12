<?php

namespace App\Services;

use App\Contracts\PaymentGateway;
use App\Exceptions\BusinessRuleViolation;
use App\Models\Order;
use App\Models\Workspace;
use App\Repositories\WorkspaceRepository;

class SubscriptionService
{
    public function __construct(
        private PaymentGateway $gateway,
        private WorkspaceRepository $workspaces,
    ) {
    }

    public function subscribe(Workspace $workspace, string $plan, string $method): void
    {
        if ($plan !== 'pro' || $workspace->plan !== 'free') {
            throw new BusinessRuleViolation('only free workspaces can upgrade to pro');
        }
        $charge = $this->gateway->charge(new Order(['reference' => 'sub-'.$workspace->reference]), $method);
        if ($charge['status'] !== 'settled') {
            throw new BusinessRuleViolation('subscription payment was not settled', 402);
        }
        $this->workspaces->upgrade($workspace, $plan, $charge['provider_ref']);
    }
}
