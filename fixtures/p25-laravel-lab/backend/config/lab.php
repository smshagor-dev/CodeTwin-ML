<?php

return [
    // Test-only state oracle and runtime tracing. Enabled only for the isolated lab.
    'enabled' => env('APP_ENV') === 'lab',
    'trace_file' => storage_path('framework/codetwin-runtime-trace.jsonl'),
    'cashback_cents' => 500,
    'free_quota' => 1,
    'pro_quota' => 100,
];
