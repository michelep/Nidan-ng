<?php
/**
 * Vista amministrativa di import/export JSON dell'intero database e configurazione.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);

if (empty($myAcl['is_admin'])) {
    echo '<div class="card"><div class="alert alert-err" role="alert">Unauthorized</div></div>';
    return;
}

$formatBytes = static function ($bytes): string {
    if ($bytes === null || $bytes === '') {
        return 'N/A';
    }
    $value = max(0.0, (float)$bytes);
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    $index = 0;
    while ($value >= 1024 && $index < count($units) - 1) {
        $value /= 1024;
        $index++;
    }
    return $index === 0 ? number_format($value, 0) . ' B' : number_format($value, 2) . ' ' . $units[$index];
};

$telemetryRes = $api->request('GET', 'retention/telemetry');
$backupTelemetry = (!empty($telemetryRes['ok']) && is_array($telemetryRes['data'])) ? $telemetryRes['data'] : [];
$backupGuardrails = is_array($backupTelemetry['guardrails'] ?? null) ? $backupTelemetry['guardrails'] : [];
$backupDisk = is_array($backupTelemetry['disk'] ?? null) ? $backupTelemetry['disk'] : [];
$backupDiskStatus = strtolower((string)($backupDisk['status'] ?? 'unknown'));
$maxImportBytes = (int)($backupGuardrails['backup_import_max_bytes'] ?? 0);
$maxImportGb = (float)($backupGuardrails['backup_import_max_gb'] ?? 0);
$diskAlertMount = null;
if (in_array($backupDiskStatus, ['warning', 'critical'], true)) {
    foreach ((array)($backupDisk['mounts'] ?? []) as $mount) {
        if (!is_array($mount)) {
            continue;
        }
        $mountStatus = strtolower((string)($mount['status'] ?? 'unknown'));
        if ($backupDiskStatus === 'critical' && $mountStatus === 'critical') {
            $diskAlertMount = $mount;
            break;
        }
        if ($backupDiskStatus === 'warning' && in_array($mountStatus, ['warning', 'critical'], true)) {
            $diskAlertMount = $mount;
            break;
        }
    }
}
$diskAlertLabels = '';
$diskAlertFree = 'N/A';
if (is_array($diskAlertMount)) {
    $labels = is_array($diskAlertMount['label_texts'] ?? null)
        ? $diskAlertMount['label_texts']
        : (is_array($diskAlertMount['labels'] ?? null) ? $diskAlertMount['labels'] : []);
    $diskAlertLabels = implode(' · ', array_map('strval', $labels));
    $diskAlertFree = $formatBytes($diskAlertMount['free_bytes'] ?? null)
        . ' (' . number_format((float)($diskAlertMount['free_percent'] ?? 0), 1) . '%)';
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $upload = $_FILES['backup_file'] ?? null;
    if (!is_array($upload) || (int)($upload['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK || empty($upload['tmp_name'])) {
        $flashError = 'Nessun file di backup caricato.';
    } else {
        $uploadSize = (int)($upload['size'] ?? 0);
        if ($uploadSize <= 0) {
            $tmpSize = @filesize((string)$upload['tmp_name']);
            $uploadSize = is_int($tmpSize) ? $tmpSize : 0;
        }
        if ($maxImportBytes > 0 && $uploadSize > $maxImportBytes) {
            $flashError = $t('File di backup troppo grande: {size} supera il limite di {max}.', [
                'size' => $formatBytes($uploadSize),
                'max' => $formatBytes($maxImportBytes),
            ]);
            $upload = null;
        }
        if (is_array($upload)) {
        $content = file_get_contents((string)$upload['tmp_name']);
        $decoded = is_string($content) && trim($content) !== '' ? json_decode($content, true) : null;
        if (!is_array($decoded)) {
            $flashError = 'File di backup non valido o non leggibile.';
        } else {
            $backupApi = new \Nidan\ApiClient\NidanApiClient(
                \Nidan\Config::apiBaseUrl(),
                \Nidan\Auth\SessionAuth::token(),
                300
            );
            $res = $backupApi->request('POST', 'backup/import', $decoded);
            if (!empty($res['ok']) && is_array($res['data'])) {
                $rows = (int)($res['data']['rows'] ?? 0);
                $tables = (int)($res['data']['tables'] ?? 0);
                $flashSuccess = $t('Database ripristinato: {rows} righe in {tables} tabelle.', [
                    'rows' => $rows,
                    'tables' => $tables,
                ]);
            } else {
                $flashError = 'Errore ripristino database: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
        }
    }
}

$confirmMessage = $t('Ripristinare il database dal file selezionato? Tutti i dati attuali saranno sostituiti.');
?>
<div id="backupPage">
  <div class="card">
    <h2>Import / Export</h2>
    <p class="muted">
      Strumenti amministrativi per esportare e ripristinare l'intero database Nidan-ng e la configurazione in formato JSON.
    </p>
  </div>

  <?php if ($backupDiskStatus === 'critical'): ?>
    <div class="card">
      <div class="alert alert-err" role="alert">
        <i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i>
        <?= $esc($t('Spazio disco critico su {labels} (libero {free}). Export o restore pesanti possono fallire: liberare spazio prima di procedere.', [
            'labels' => $diskAlertLabels !== '' ? $diskAlertLabels : $t('mount disco'),
            'free' => $diskAlertFree,
        ])) ?>
      </div>
    </div>
  <?php elseif ($backupDiskStatus === 'warning'): ?>
    <div class="card">
      <div class="alert alert-warn" role="alert">
        <i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i>
        <?= $esc($t('Spazio disco insufficiente su {labels} (libero {free}). Verificare lo spazio disponibile prima di export o restore pesanti.', [
            'labels' => $diskAlertLabels !== '' ? $diskAlertLabels : $t('mount disco'),
            'free' => $diskAlertFree,
        ])) ?>
      </div>
    </div>
  <?php endif; ?>

  <div class="card">
    <h2>Esporta Database</h2>
    <p class="muted">Scarica un backup completo del database e della configurazione in formato JSON.</p>
    <a class="btn btn-primary" href="backup_export.php">
      <i class="fa-solid fa-download" aria-hidden="true"></i> Scarica Backup JSON
    </a>
  </div>

  <div class="card">
    <h2>Ripristina Database</h2>
    <div class="alert alert-err">
      <i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i>
      Attenzione: il ripristino sostituisce tutti i dati attuali del database. L'operazione è irreversibile.
    </div>
    <form method="post" enctype="multipart/form-data" data-confirm="<?= $esc($confirmMessage) ?>">
      <?php if ($maxImportBytes > 0): ?>
        <input type="hidden" name="MAX_FILE_SIZE" value="<?= $maxImportBytes ?>">
      <?php endif; ?>
      <label>File di backup JSON
        <input type="file" name="backup_file" accept=".json,application/json" required>
      </label>
      <?php if ($maxImportBytes > 0): ?>
        <p class="muted">
          <?= $esc($t('Dimensione massima file di restore: {max}.', ['max' => $formatBytes($maxImportBytes)])) ?>
        </p>
      <?php endif; ?>
      <button type="submit" class="btn btn-danger">
        <i class="fa-solid fa-upload" aria-hidden="true"></i> Ripristina Database
      </button>
    </form>
  </div>
</div>
<script src="/js/backup.js" defer></script>
