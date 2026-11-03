<?php

namespace App\Services;

use App\Exceptions\BusinessRuleViolation;
use App\Models\Workspace;
use App\Repositories\WorkspaceRepository;

class ExportService
{
    public function __construct(
        private EntitlementService $entitlements,
        private WorkspaceRepository $workspaces,
    ) {
    }

    public function export(Workspace $workspace, string $format): void
    {
        if (! $this->entitlements->allows($workspace, 'exports')) {
            throw new BusinessRuleViolation('exports require the Pro plan', 402);
        }
        $this->workspaces->recordExport($workspace, $format);
    }
}
