<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$sourceRoot = $root . '/src';
$failures = [];
$iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($sourceRoot, FilesystemIterator::SKIP_DOTS));
foreach ($iterator as $file) {
    if (!$file->isFile() || $file->getExtension() !== 'php') {
        continue;
    }
    $relative = substr($file->getPathname(), strlen($sourceRoot) + 1);
    $directory = dirname($relative);
    $expectedNamespace = 'GlpiPlugin\\Securescan';
    if ($directory !== '.') {
        $expectedNamespace .= '\\' . str_replace(DIRECTORY_SEPARATOR, '\\', $directory);
    }
    $source = file_get_contents($file->getPathname());
    if (!is_string($source)
        || preg_match('/^namespace\s+([^;]+);/m', $source, $namespaceMatch) !== 1
        || trim($namespaceMatch[1]) !== $expectedNamespace
    ) {
        $failures[] = $relative . ': namespace does not match PSR-4 directory';
        continue;
    }
    if (preg_match('/^(?:final\s+|abstract\s+)?(?:class|interface|trait|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/m', $source, $classMatch) !== 1) {
        $failures[] = $relative . ': no class-like declaration found';
        continue;
    }
    $expectedClass = pathinfo($relative, PATHINFO_FILENAME);
    if ($classMatch[1] !== $expectedClass) {
        $failures[] = $relative . ': class name does not match file name';
    }
}
if ($failures !== []) {
    foreach ($failures as $failure) {
        fwrite(STDERR, "FAIL: {$failure}\n");
    }
    exit(1);
}
fwrite(STDOUT, "PASS: all source files use the SecureScan PSR-4 namespace and path mapping\n");
