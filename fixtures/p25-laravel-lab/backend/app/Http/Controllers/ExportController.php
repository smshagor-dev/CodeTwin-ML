<?php

namespace App\Http\Controllers;

use App\Repositories\WorkspaceRepository;
use App\Services\ExportService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

class ExportController extends Controller
{
    public function store(Request $request, string $reference, WorkspaceRepository $workspaces, ExportService $exports)
    {
        $workspace = $workspaces->findByReference($reference);
        Gate::authorize('use', $workspace);
        $exports->export($workspace, (string) $request->input('format', 'csv'));

        return response()->json(['status' => 'queued'], 202);
    }
}
