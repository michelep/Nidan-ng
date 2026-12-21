<?php
declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../src/I18n/LangTools.php';

use Nidan\ApiClient\NidanApiClient;
use Nidan\Auth\SessionAuth;
use Nidan\Config;
use Nidan\I18n\LangTools;

SessionAuth::start();
LangTools::boot();

if (!SessionAuth::isAuthenticated()) {
    header('Location: login.php');
    exit;
}

$client = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token(), 300);
$meRes = $client->request('GET', 'acl/me');
if (empty($meRes['ok']) || empty($meRes['data']['is_admin'])) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Unauthorized';
    exit;
}

$res = $client->request('GET', 'backup/export');
if (empty($res['ok'])) {
    $status = (int)($res['status'] ?? 0);
    http_response_code($status >= 400 && $status < 600 ? $status : 502);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'ok' => false,
        'error' => (string)($res['error'] ?? LangTools::t('Errore esportazione database.')),
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

$filename = 'nidan-backup-' . date('Ymd-His') . '.json';
header('Content-Type: application/json; charset=utf-8');
header('Content-Disposition: attachment; filename="' . $filename . '"');
header('Cache-Control: no-store');
echo json_encode($res['data'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
