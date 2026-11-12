<?php

namespace App\Http\Controllers\Legacy;

use App\Http\Controllers\Controller;
use App\Repositories\WorkspaceRepository;
use Illuminate\Support\Facades\Gate;

class LegacyUsageController extends Controller
{
    public function store(string $reference, WorkspaceRepository $workspaces)
    {
        $workspace = $workspaces->findByReference($reference);
        Gate::authorize('use', $workspace);
        // Deliberate defect: the v1 route records usage without the v2 quota service.
        $workspaces->recordUsage($workspace, 'v1');

        return ['status' => 'recorded'];
    }
}
