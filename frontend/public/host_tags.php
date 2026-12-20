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

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    json_response(405, ['ok' => false, 'error' => LangTools::t('Metodo non consentito.')]);
}

$rawBody = file_get_contents('php://input');
$input = is_string($rawBody) && trim($rawBody) !== '' ? json_decode($rawBody, true) : null;
if (!is_array($input)) {
    $input = $_POST;
}

$action = (string)($input['action'] ?? '');
$hostId = (int)($input['host_id'] ?? 0);
if ($hostId <= 0) {
    json_response(400, ['ok' => false, 'error' => LangTools::t('ID nodo non valido.')]);
}

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());

if ($action === 'add') {
    $tagName = trim((string)($input['tag_name'] ?? ''));
    if ($tagName === '') {
        json_response(400, ['ok' => false, 'error' => LangTools::t('Il nome del tag è obbligatorio.')]);
    }
    $res = $api->request('POST', "hosts/{$hostId}/tags", ['tag_name' => $tagName]);
    $successMessage = LangTools::t('Tag aggiunto al nodo.');
} elseif ($action === 'remove') {
    $tagId = (int)($input['tag_id'] ?? 0);
    if ($tagId <= 0) {
        json_response(400, ['ok' => false, 'error' => LangTools::t('ID tag non valido.')]);
    }
    $res = $api->request('DELETE', "hosts/{$hostId}/tags/{$tagId}");
    $successMessage = LangTools::t('Tag rimosso dal nodo.');
} else {
    json_response(400, ['ok' => false, 'error' => LangTools::t('Azione non valida.')]);
}

if (empty($res['ok'])) {
    $status = (int)($res['status'] ?? 0);
    if ($status < 400 || $status > 599) {
        $status = 502;
    }
    $error = (string)($res['error'] ?? LangTools::t('Errore aggiornamento tag.'));
    json_response($status, ['ok' => false, 'error' => LangTools::t($error)]);
}

$hostRes = $api->request('GET', "hosts/{$hostId}");
$tags = [];
if (!empty($hostRes['ok']) && is_array($hostRes['data']) && is_array($hostRes['data']['tags'] ?? null)) {
    $tags = $hostRes['data']['tags'];
}

json_response(200, [
    'ok' => true,
    'data' => ['tags' => $tags],
    'message' => $successMessage,
]);
