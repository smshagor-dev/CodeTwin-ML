<?php

namespace App\Support;

/**
 * Test-only runtime tracing adapter for the isolated lab. Records the matched route, its
 * resolved middleware, and for each SQL statement the application call stack that issued
 * it. Never records headers, bodies, query bindings or credentials.
 */
class RuntimeTraceRecorder
{
    public static function applicationFrames(): array
    {
        $base = str_replace('\\', '/', base_path()).'/';
        $frames = [];
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 96) as $frame) {
            $class = $frame['class'] ?? '';
            if (! str_starts_with($class, 'App\\') || str_starts_with($class, 'App\\Support\\') || $class === \App\Http\Middleware\RecordRuntimeTrace::class) {
                continue;
            }
            $file = str_replace('\\', '/', $frame['file'] ?? '');
            $frames[] = [
                'class' => $class,
                'function' => $frame['function'],
                'call_file' => str_starts_with($file, $base) ? substr($file, strlen($base)) : null,
                'call_line' => $frame['line'] ?? null,
            ];
        }

        return $frames;
    }

    /** Where application code issued the statement: the first non-vendor frame's file and line. */
    public static function querySite(): ?array
    {
        $base = str_replace('\\', '/', base_path()).'/';
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 96) as $frame) {
            $file = str_replace('\\', '/', $frame['file'] ?? '');
            if (str_starts_with($file, $base) && ! str_starts_with($file, $base.'vendor/')
                && ! str_starts_with($file, $base.'app/Support/') && ! str_ends_with($file, 'RecordRuntimeTrace.php')) {
                return ['file' => substr($file, strlen($base)), 'line' => $frame['line'] ?? null];
            }
        }

        return null;
    }

    public static function append(array $record): void
    {
        $line = json_encode($record, JSON_UNESCAPED_SLASHES)."\n";
        file_put_contents(config('lab.trace_file'), $line, FILE_APPEND | LOCK_EX);
    }
}
