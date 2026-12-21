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

$reportId = (int)($_GET['id'] ?? 0);
if ($reportId <= 0) {
    http_response_code(400);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Invalid report ID';
    exit;
}

$client = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token(), 120);
$detailRes = $client->request('GET', "reports/{$reportId}");
if (empty($detailRes['ok']) || !is_array($detailRes['data'])) {
    $status = (int)($detailRes['status'] ?? 502);
    http_response_code($status >= 400 && $status < 600 ? $status : 502);
    header('Content-Type: text/plain; charset=utf-8');
    echo (string)($detailRes['error'] ?? LangTools::t('Report non disponibile.'));
    exit;
}
$detail = $detailRes['data'];
if (($detail['status'] ?? '') !== 'completed' || empty($detail['has_artifact'])) {
    http_response_code(409);
    header('Content-Type: text/plain; charset=utf-8');
    echo LangTools::t('Report non ancora disponibile.');
    exit;
}

$fileRes = $client->request('GET', "reports/{$reportId}/download");
if (empty($fileRes['ok'])) {
    $status = (int)($fileRes['status'] ?? 502);
    http_response_code($status >= 400 && $status < 600 ? $status : 502);
    header('Content-Type: text/plain; charset=utf-8');
    echo (string)($fileRes['error'] ?? LangTools::t('Errore download report.'));
    exit;
}

$effectiveFormat = strtolower((string)($detail['effective_format'] ?? $detail['format'] ?? 'html'));
$contentTypes = [
    'html' => 'text/html; charset=utf-8',
    'pdf' => 'application/pdf',
    'json' => 'application/json; charset=utf-8',
    'csv' => 'text/csv; charset=utf-8',
];
$filename = (string)($detail['download_filename'] ?? ('nidan-report-' . $reportId . '.' . $effectiveFormat));
$body = $fileRes['data'];
if (is_array($body)) {
    $body = json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
}
header('Content-Type: ' . ($contentTypes[$effectiveFormat] ?? 'application/octet-stream'));
header('Content-Disposition: attachment; filename="' . str_replace('"', '', $filename) . '"');
header('Cache-Control: no-store');
if (!empty($detail['pdf_fallback'])) {
    header('X-Nidan-Report-PDF-Fallback: html');
}
echo is_string($body) ? $body : '';
