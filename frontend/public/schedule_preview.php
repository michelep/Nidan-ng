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

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    json_response(405, ['ok' => false, 'error' => LangTools::t('Metodo non consentito.')]);
}

$scheduleType = isset($_GET['schedule_type']) && is_string($_GET['schedule_type'])
    ? trim($_GET['schedule_type'])
    : 'interval';
if (!in_array($scheduleType, ['manual', 'interval', 'cron'], true)) {
    json_response(400, ['ok' => false, 'error' => LangTools::t('Tipo tempistica non valido')]);
}

$params = ['schedule_type' => $scheduleType];
$intervalRaw = isset($_GET['interval_minutes']) && is_scalar($_GET['interval_minutes'])
    ? trim((string)$_GET['interval_minutes'])
    : '';
if ($intervalRaw !== '' && ctype_digit($intervalRaw)) {
    $params['interval_minutes'] = (int)$intervalRaw;
}
$cronExpr = isset($_GET['cron_expr']) && is_string($_GET['cron_expr'])
    ? trim($_GET['cron_expr'])
    : '';
if ($cronExpr !== '') {
    $params['cron_expr'] = substr($cronExpr, 0, 100);
}
$params['is_enabled'] = isset($_GET['is_enabled']) && (string)$_GET['is_enabled'] !== '0' ? 'true' : 'false';

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());
$res = $api->request('GET', 'schedules/preview?' . http_build_query($params));
if (empty($res['ok']) || !is_array($res['data'])) {
    $status = (int)($res['status'] ?? 0);
    if ($status < 400 || $status > 599) {
        $status = 502;
    }
    $error = (string)($res['error'] ?? LangTools::t('Anteprima pianificazione non disponibile.'));
    json_response($status, ['ok' => false, 'error' => LangTools::t($error)]);
}

$data = $res['data'];
json_response(200, [
    'ok' => true,
    'data' => [
        'schedule_type' => (string)($data['schedule_type'] ?? $scheduleType),
        'interval_minutes' => isset($data['interval_minutes']) ? (int)$data['interval_minutes'] : null,
        'cron_expr' => isset($data['cron_expr']) ? (string)$data['cron_expr'] : null,
        'next_run_at' => $data['next_run_at'] ?? null,
    ],
]);
