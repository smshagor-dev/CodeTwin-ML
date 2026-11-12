<?php

namespace App\Http\Controllers;

use App\Repositories\WorkspaceRepository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

class WorkspaceController extends Controller
{
    public function __construct(private WorkspaceRepository $workspaces)
    {
    }

    public function store(Request $request)
    {
        $data = $request->validate(['reference' => 'required|string|max:128|unique:workspaces,reference', 'tenant' => 'required|string']);
        if ($data['tenant'] !== $request->user()->tenant_id) {
            abort(403);
        }
        $workspace = $this->workspaces->create($request->user(), $data['reference']);

        return response()->json(['workspace' => $workspace->only(['reference', 'plan', 'quota_limit'])], 201);
    }

    public function show(string $reference)
    {
        $workspace = $this->workspaces->findByReference($reference);
        Gate::authorize('use', $workspace);

        return ['workspace' => $workspace->only(['reference', 'plan', 'quota_limit'])];
    }
}
