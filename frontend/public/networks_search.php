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

$q = isset($_GET['q']) && is_string($_GET['q']) ? trim($_GET['q']) : '';
if (strlen($q) > 200) {
    $q = substr($q, 0, 200);
}
$siteIdRaw = isset($_GET['site_id']) && is_scalar($_GET['site_id']) ? trim((string)$_GET['site_id']) : '';
$siteId = $siteIdRaw !== '' && ctype_digit($siteIdRaw) && (int)$siteIdRaw > 0 ? (int)$siteIdRaw : null;
$limitRaw = isset($_GET['limit']) && is_scalar($_GET['limit']) ? trim((string)$_GET['limit']) : '50';
$limit = ctype_digit($limitRaw) ? (int)$limitRaw : 50;
$limit = max(1, min(100, $limit));
$offsetRaw = isset($_GET['offset']) && is_scalar($_GET['offset']) ? trim((string)$_GET['offset']) : '0';
$offset = ctype_digit($offsetRaw) ? max(0, min(1000000, (int)$offsetRaw)) : 0;

$params = ['limit' => $limit, 'offset' => $offset];
if ($q !== '') {
    $params['q'] = $q;
}
if ($siteId !== null) {
    $params['site_id'] = $siteId;
}

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());
$res = $api->request('GET', 'networks?' . http_build_query($params));
if (empty($res['ok']) || !is_array($res['data'])) {
    $status = (int)($res['status'] ?? 0);
    if ($status < 400 || $status > 599) {
        $status = 502;
    }
    $error = (string)($res['error'] ?? LangTools::t('Errore ricerca reti.'));
    json_response($status, ['ok' => false, 'error' => LangTools::t($error)]);
}

$networks = [];
foreach ($res['data'] as $row) {
    if (!is_array($row)) {
        continue;
    }
    $networks[] = [
        'id' => (int)($row['id'] ?? 0),
        'name' => (string)($row['name'] ?? ''),
        'cidr' => (string)($row['cidr'] ?? ''),
        'site_id' => isset($row['site_id']) && $row['site_id'] !== null ? (int)$row['site_id'] : null,
        'vlan_id' => isset($row['vlan_id']) && $row['vlan_id'] !== null ? (int)$row['vlan_id'] : null,
        'is_active' => !empty($row['is_active']),
    ];
}

json_response(200, [
    'ok' => true,
    'data' => $networks,
    'meta' => ['limit' => $limit, 'offset' => $offset, 'count' => count($networks)],
]);
