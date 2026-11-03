<?php

// Every isolated lab copy shares one installed vendor tree (linked, never copied), so the
// application's own classes are loaded relative to this copy instead of through Composer,
// whose base directory would resolve to the shared install.
require __DIR__.'/../vendor/autoload.php';

spl_autoload_register(static function (string $class): void {
    $base = dirname(__DIR__);
    foreach (['App\\' => '/app/', 'Database\\Seeders\\' => '/database/seeders/', 'Tests\\' => '/tests/'] as $prefix => $dir) {
        if (str_starts_with($class, $prefix)) {
            $file = $base.$dir.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
            if (is_file($file)) {
                require $file;
            }

            return;
        }
    }
}, true, true);
