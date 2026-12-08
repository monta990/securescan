<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$forbiddenFunctions = ['exec', 'shell_exec', 'system', 'passthru', 'popen', 'pcntl_exec'];
$failures = [];

$findForbiddenTokens = static function (string $source) use ($forbiddenFunctions): array {
    $found = [];
    $tokens = token_get_all($source);
    for ($index = 0, $count = count($tokens); $index < $count; $index++) {
        $token = $tokens[$index];
        if (is_array($token) && $token[0] === T_EVAL) {
            $found[] = 'eval language construct is forbidden';
            continue;
        }
        if (!is_array($token) || !in_array($token[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true)) {
            continue;
        }
        $name = strtolower(ltrim($token[1], '\\'));
        if (!in_array($name, $forbiddenFunctions, true)) {
            continue;
        }
        $next = $index + 1;
        while ($next < $count && is_array($tokens[$next]) && in_array($tokens[$next][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
            $next++;
        }
        if (($tokens[$next] ?? null) === '(') {
            $found[] = 'forbidden function call ' . $name . '()';
        }
    }
    return $found;
};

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
    foreach ($findForbiddenTokens($source) as $finding) {
        $failures[] = $file->getFilename() . ': ' . $finding;
    }
}

$probeFindings = $findForbiddenTokens('<?php eval("1 + 1"); \\exec("id");');
if (count($probeFindings) !== 2) {
    $failures[] = 'security scanner regression probe must detect both eval and fully qualified \\exec()';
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
fwrite(STDOUT, "PASS: source scan detects eval and fully qualified forbidden calls; ClamAV uses validated argv\n");
