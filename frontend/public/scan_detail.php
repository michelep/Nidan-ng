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

$rawId = $_GET['id'] ?? '';
if (!is_string($rawId) && !is_int($rawId)) {
    json_response(400, ['ok' => false, 'error' => LangTools::t('ID scansione non valido.')]);
}
if (!preg_match('/^\d+$/', (string)$rawId) || (int)$rawId <= 0) {
    json_response(400, ['ok' => false, 'error' => LangTools::t('ID scansione non valido.')]);
}

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());
$res = $api->request('GET', 'scans/' . (int)$rawId);

if (!empty($res['ok'])) {
    json_response(200, ['ok' => true, 'data' => $res['data']]);
}

$status = (int)($res['status'] ?? 0);
if ($status < 400 || $status > 599) {
    $status = 502;
}
$error = (string)($res['error'] ?? LangTools::t('Errore caricamento dettagli scansione'));
json_response($status, ['ok' => false, 'error' => LangTools::t($error)]);
