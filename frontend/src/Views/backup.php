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

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $upload = $_FILES['backup_file'] ?? null;
    if (!is_array($upload) || (int)($upload['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK || empty($upload['tmp_name'])) {
        $flashError = 'Nessun file di backup caricato.';
    } else {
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

$confirmMessage = $t('Ripristinare il database dal file selezionato? Tutti i dati attuali saranno sostituiti.');
?>
<div id="backupPage">
  <div class="card">
    <h2>Import / Export</h2>
    <p class="muted">
      Strumenti amministrativi per esportare e ripristinare l'intero database Nidan-ng e la configurazione in formato JSON.
    </p>
  </div>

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
      <label>File di backup JSON
        <input type="file" name="backup_file" accept=".json,application/json" required>
      </label>
      <button type="submit" class="btn btn-danger">
        <i class="fa-solid fa-upload" aria-hidden="true"></i> Ripristina Database
      </button>
    </form>
  </div>
</div>
<script src="/js/backup.js" defer></script>
