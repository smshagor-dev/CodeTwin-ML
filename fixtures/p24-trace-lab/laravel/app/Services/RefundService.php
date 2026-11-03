<?php

namespace App\Services;

use App\Repositories\RefundRepository;

class RefundService
{
    public function __construct(private RefundRepository $repository)
    {
    }

    public function approve(string $refundId): void
    {
        $this->repository->markApproved($refundId);
    }
}
