#!/usr/bin/env php
<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit(1);
}

$args = array_slice($argv, 1);
$lockFile = getenv('NIDAN_RETENTION_LOCK_FILE') ?: '/tmp/nidan-retention.lock';
for ($i = 0; $i < count($args); $i++) {
    $arg = $args[$i];
    if ($arg === '--lock-file' && isset($args[$i + 1])) {
        $lockFile = $args[$i + 1];
    } elseif (str_starts_with($arg, '--lock-file=')) {
        $lockFile = substr($arg, strlen('--lock-file='));
    }
}
if (trim($lockFile) === '') {
    $lockFile = '/tmp/nidan-retention.lock';
}

$rootDir = dirname(__DIR__, 2);
$backendDir = $rootDir . '/backend';
$workerScript = $backendDir . '/workers/retention_worker.py';
if (!is_file($workerScript)) {
    fwrite(STDERR, "[retention] worker Python non trovato: {$workerScript}\n");
    exit(1);
}

$lockDir = dirname($lockFile);
if ($lockDir !== '' && !is_dir($lockDir)) {
    @mkdir($lockDir, 0770, true);
}
$lockHandle = @fopen($lockFile, 'c+');
if ($lockHandle === false) {
    fwrite(STDERR, "[retention] impossibile aprire il lock file: {$lockFile}\n");
    exit(1);
}
if (!flock($lockHandle, LOCK_EX | LOCK_NB)) {
    fclose($lockHandle);
    fwrite(STDERR, "[retention] worker gia in esecuzione (lock: {$lockFile})\n");
    exit(2);
}
ftruncate($lockHandle, 0);
fwrite($lockHandle, 'pid=' . getmypid() . ' wrapper=php started_at=' . gmdate('c') . "\n");
fflush($lockHandle);

$pythonCandidates = [];
$envPython = getenv('NIDAN_BACKEND_PYTHON');
if (is_string($envPython) && $envPython !== '') {
    $pythonCandidates[] = $envPython;
}
$pythonCandidates[] = $backendDir . '/.venv/bin/python';
$pythonCandidates[] = $backendDir . '/venv/bin/python';
$pythonCandidates[] = 'python3';
$python = null;
foreach ($pythonCandidates as $candidate) {
    if (str_contains($candidate, '/')) {
        if (is_file($candidate) && is_executable($candidate)) {
            $python = $candidate;
            break;
        }
    } else {
        $python = $candidate;
        break;
    }
}
if ($python === null) {
    flock($lockHandle, LOCK_UN);
    fclose($lockHandle);
    fwrite(STDERR, "[retention] interprete Python backend non trovato\n");
    exit(1);
}

$command = array_merge(
    [$python, $workerScript],
    $args,
    ['--lock-file', $lockFile, '--lock-held']
);
$descriptors = [
    0 => STDIN,
    1 => STDOUT,
    2 => STDERR,
];
$process = proc_open($command, $descriptors, $pipes, $backendDir, null, ['bypass_shell' => true]);
if (!is_resource($process)) {
    flock($lockHandle, LOCK_UN);
    fclose($lockHandle);
    fwrite(STDERR, "[retention] avvio worker fallito\n");
    exit(1);
}
$exitCode = proc_close($process);
flock($lockHandle, LOCK_UN);
fclose($lockHandle);
exit($exitCode);
