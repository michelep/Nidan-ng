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

$scheduleId = (int)($input['schedule_id'] ?? 0);
if ($scheduleId <= 0) {
    json_response(400, ['ok' => false, 'error' => LangTools::t('ID pianificazione non valido.')]);
}
if (!array_key_exists('is_enabled', $input) || !is_bool($input['is_enabled'])) {
    json_response(400, ['ok' => false, 'error' => LangTools::t('Stato pianificazione non valido.')]);
}
$desiredEnabled = $input['is_enabled'];

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());
$res = $api->request('PATCH', "schedules/{$scheduleId}", ['is_enabled' => $desiredEnabled]);
if (empty($res['ok'])) {
    $status = (int)($res['status'] ?? 0);
    if ($status < 400 || $status > 599) {
        $status = 502;
    }
    $error = (string)($res['error'] ?? LangTools::t('Errore aggiornamento pianificazione.'));
    json_response($status, ['ok' => false, 'error' => LangTools::t($error)]);
}

$data = is_array($res['data'] ?? null) ? $res['data'] : [];
$enabled = array_key_exists('is_enabled', $data) ? (bool)$data['is_enabled'] : $desiredEnabled;
json_response(200, [
    'ok' => true,
    'data' => $data,
    'message' => $enabled
        ? LangTools::t('Pianificazione attivata.')
        : LangTools::t('Pianificazione disattivata.'),
]);
