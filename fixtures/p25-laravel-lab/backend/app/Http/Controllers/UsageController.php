<?php

namespace App\Http\Controllers;

use App\Repositories\WorkspaceRepository;
use App\Services\QuotaService;
use Illuminate\Support\Facades\Gate;

class UsageController extends Controller
{
    public function store(string $reference, WorkspaceRepository $workspaces, QuotaService $quota)
    {
        $workspace = $workspaces->findByReference($reference);
        Gate::authorize('use', $workspace);
        $quota->consume($workspace, 'v2');

        return ['status' => 'recorded'];
    }
}
