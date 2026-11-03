<?php

namespace App\Services;

use App\Exceptions\BusinessRuleViolation;
use App\Models\Workspace;
use App\Repositories\WorkspaceRepository;
use Illuminate\Support\Facades\DB;

class QuotaService
{
    public function __construct(private WorkspaceRepository $workspaces)
    {
    }

    public function consume(Workspace $workspace, string $route): void
    {
        DB::transaction(function () use ($workspace, $route) {
            if ($this->workspaces->usageCount($workspace) >= $workspace->quota_limit) {
                throw new BusinessRuleViolation('API usage quota exhausted', 429);
            }
            $this->workspaces->recordUsage($workspace, $route);
        });
    }
}
