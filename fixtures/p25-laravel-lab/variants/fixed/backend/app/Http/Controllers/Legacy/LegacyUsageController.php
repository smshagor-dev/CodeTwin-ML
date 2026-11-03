<?php

namespace App\Http\Controllers\Legacy;

use App\Http\Controllers\Controller;
use App\Repositories\WorkspaceRepository;
use App\Services\QuotaService;
use Illuminate\Support\Facades\Gate;

class LegacyUsageController extends Controller
{
    public function store(string $reference, WorkspaceRepository $workspaces, QuotaService $quota)
    {
        $workspace = $workspaces->findByReference($reference);
        Gate::authorize('use', $workspace);
        $quota->consume($workspace, 'v1');

        return ['status' => 'recorded'];
    }
}
