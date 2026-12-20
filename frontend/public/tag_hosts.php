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

$tag = trim((string)($_GET['tag'] ?? ''));
if ($tag === '') {
    json_response(400, ['ok' => false, 'error' => LangTools::t('Tag non valido.')]);
}

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());
$res = $api->request('GET', 'hosts?' . http_build_query(['tag' => $tag]));

if (empty($res['ok'])) {
    $status = (int)($res['status'] ?? 0);
    if ($status < 400 || $status > 599) {
        $status = 502;
    }
    $error = (string)($res['error'] ?? LangTools::t('Errore caricamento nodi.'));
    json_response($status, ['ok' => false, 'error' => LangTools::t($error)]);
}

$hosts = [];
if (is_array($res['data'])) {
    foreach ($res['data'] as $host) {
        if (!is_array($host)) {
            continue;
        }
        $hosts[] = [
            'id' => (int)($host['id'] ?? 0),
            'ip_address' => (string)($host['ip_address'] ?? ''),
            'hostname' => (string)($host['hostname'] ?? ''),
            'status' => (string)($host['status'] ?? 'unknown'),
        ];
    }
}

json_response(200, [
    'ok' => true,
    'data' => [
        'tag' => $tag,
        'hosts' => $hosts,
    ],
]);
