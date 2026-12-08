<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$forbiddenFunctions = ['exec', 'shell_exec', 'system', 'passthru', 'popen', 'pcntl_exec'];
$failures = [];
$iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/src', FilesystemIterator::SKIP_DOTS));
foreach ($iterator as $file) {
    if (!$file->isFile() || $file->getExtension() !== 'php') {
        continue;
    }
    $source = file_get_contents($file->getPathname());
    if (!is_string($source)) {
        $failures[] = $file->getFilename() . ': source cannot be read';
        continue;
    }
    $tokens = token_get_all($source);
    for ($index = 0, $count = count($tokens); $index < $count; $index++) {
        $token = $tokens[$index];
        if ($token === T_EVAL) {
            $failures[] = $file->getFilename() . ': eval language construct is forbidden';
            continue;
        }
        if (!is_array($token) || $token[0] !== T_STRING) {
            continue;
        }
        $name = strtolower($token[1]);
        if (!in_array($name, $forbiddenFunctions, true)) {
            continue;
        }
        $next = $index + 1;
        while ($next < $count && is_array($tokens[$next]) && in_array($tokens[$next][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
            $next++;
        }
        if (($tokens[$next] ?? null) === '(') {
            $failures[] = $file->getFilename() . ': forbidden function call ' . $name . '()';
        }
    }
}

$antivirus = file_get_contents($root . '/src/Antivirus.php');
if (!is_string($antivirus)
    || !str_contains($antivirus, 'proc_open($argv,')
    || !str_contains($antivirus, 'buildCommandArgv($template, $file)')
) {
    $failures[] = 'ClamAV process execution must use the validated argument vector, without a shell';
}

if ($failures !== []) {
    foreach (array_unique($failures) as $failure) {
        fwrite(STDERR, "FAIL: {$failure}\n");
    }
    exit(1);
}
fwrite(STDOUT, "PASS: source scan found no forbidden shell/eval calls; ClamAV uses validated argv\n");
