<?php

namespace App\Http\Controllers;

use App\Repositories\WorkspaceRepository;
use App\Services\SubscriptionService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

class SubscriptionController extends Controller
{
    public function store(Request $request, string $reference, WorkspaceRepository $workspaces, SubscriptionService $subscriptions)
    {
        $workspace = $workspaces->findByReference($reference);
        Gate::authorize('use', $workspace);
        $subscriptions->subscribe($workspace, (string) $request->input('plan'), (string) $request->input('payment_method', 'sandbox-card'));

        return response()->json(['plan' => 'pro'], 201);
    }
}
