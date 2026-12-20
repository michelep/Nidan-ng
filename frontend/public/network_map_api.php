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

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());
$endpoint = (string)($_GET['endpoint'] ?? 'graph');

if ($endpoint === 'host') {
    $hostId = (int)($_GET['id'] ?? 0);
    if ($hostId <= 0) {
        json_response(400, ['ok' => false, 'error' => LangTools::t('ID nodo non valido.')]);
    }
    $res = $api->request('GET', "network-map/host/{$hostId}");
} elseif ($endpoint === 'search') {
    $q = trim((string)($_GET['q'] ?? ''));
    if (mb_strlen($q) < 2) {
        json_response(200, ['ok' => true, 'data' => ['query' => $q, 'hits' => [], 'truncated' => false, 'fallback' => false]]);
    }
    $limit = max(1, min(50, (int)($_GET['limit'] ?? 25)));
    $res = $api->request('GET', 'network-map/search?' . http_build_query(['q' => $q, 'limit' => $limit]));
} else {
    $allowedScopes = ['sites', 'site', 'network', 'cluster', 'host'];
    $scopeType = (string)($_GET['scope_type'] ?? 'sites');
    if (!in_array($scopeType, $allowedScopes, true)) {
        $scopeType = 'sites';
    }
    $params = [
        'scope_type' => $scopeType,
        'depth' => max(1, min(2, (int)($_GET['depth'] ?? 1))),
        'include_stale' => ((string)($_GET['include_stale'] ?? '1')) === '1' ? 1 : 0,
        'include_fdb' => ((string)($_GET['include_fdb'] ?? '1')) === '1' ? 1 : 0,
        'limit' => max(10, min(500, (int)($_GET['limit'] ?? 150))),
    ];
    if (isset($_GET['scope_id']) && (string)$_GET['scope_id'] !== '') {
        $params['scope_id'] = max(0, (int)$_GET['scope_id']);
    }
    $clusterRole = (string)($_GET['cluster_role'] ?? '');
    if ($clusterRole !== '' && in_array($clusterRole, ['server', 'workstation', 'iot', 'other', 'unlinked', 'infra'], true)) {
        $params['cluster_role'] = $clusterRole;
    }
    $res = $api->request('GET', 'network-map/graph?' . http_build_query($params));
}

if (!empty($res['ok'])) {
    json_response(200, ['ok' => true, 'data' => $res['data']]);
}

$status = (int)($res['status'] ?? 0);
if ($status < 400 || $status > 599) {
    $status = 502;
}
$error = (string)($res['error'] ?? LangTools::t('Errore caricamento Network Map.'));
json_response($status, ['ok' => false, 'error' => LangTools::t($error)]);
