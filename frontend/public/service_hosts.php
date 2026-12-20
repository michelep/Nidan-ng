<?php
declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../src/I18n/LangTools.php';

use Nidan\ApiClient\NidanApiClient;
use Nidan\Auth\SessionAuth;
use Nidan\Config;
use Nidan\I18n\LangTools;

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

SessionAuth::start();
LangTools::boot();

function json_response(int $status, array $payload): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

if (!SessionAuth::isAuthenticated()) {
    json_response(401, ['ok' => false, 'error' => LangTools::t('Sessione non autenticata.')]);
}

$service = trim((string)($_GET['service'] ?? ''));
if ($service === '') {
    json_response(400, ['ok' => false, 'error' => LangTools::t('Nome servizio non valido')]);
}

$limit = (int)($_GET['limit'] ?? 10);
if ($limit < 1 || $limit > 100) {
    $limit = 10;
}
$offset = max(0, (int)($_GET['offset'] ?? 0));

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());
$path = 'services/' . rawurlencode($service) . '/hosts/paged?' . http_build_query([
    'limit' => $limit,
    'offset' => $offset,
]);
$res = $api->request('GET', $path);

if (empty($res['ok'])) {
    $status = (int)($res['status'] ?? 0);
    if ($status < 400 || $status > 599) {
        $status = 502;
    }
    $error = (string)($res['error'] ?? LangTools::t('Errore caricamento nodi.'));
    json_response($status, ['ok' => false, 'error' => LangTools::t($error)]);
}

json_response(200, ['ok' => true, 'data' => $res['data']]);
