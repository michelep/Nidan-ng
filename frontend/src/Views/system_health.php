<?php
/**
 * Vista amministrativa System Health con configurazione Data Retention.
 *
 * Consente di visualizzare/modificare le policy di retention, eseguire dry-run
 * con anteprima conteggi e richiedere l'esecuzione asincrona del worker CLI.
 */

declare(strict_types=1);

use Nidan\Auth\SessionAuth;
use Nidan\I18n\LangTools;

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$t = static fn(string $text, array $params = []): string => LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$isAdmin = !empty($myAcl['is_admin']);
$canReadRetention = $isAdmin
    || !empty($perms['retention']['read'])
    || !empty($perms['retention']['write']);
$canWriteRetention = $isAdmin || !empty($perms['retention']['write']);
$canReadUpdates = $isAdmin
    || !empty($perms['updates']['read'])
    || !empty($perms['updates']['write']);
$canWriteUpdates = $isAdmin || !empty($perms['updates']['write']);

if (!$canReadRetention && !$canReadUpdates) {
    echo '<div class="card"><div class="alert alert-err" role="alert">Unauthorized</div></div>';
    return;
}

$csrfToken = SessionAuth::csrfToken();
$dryRunPreview = null;

$datasetLabels = [
    'monitor_checks' => $t('Check di monitoraggio'),
    'port_history' => $t('Storico porte'),
    'action_logs' => $t('Log azioni'),
    'notification_history' => $t('Storico notifiche'),
];
$modeLabels = [
    'delete' => $t('Elimina'),
    'rollup_then_delete' => $t('Rollup poi elimina'),
];
$statusLabels = [
    'running' => $t('In esecuzione'),
    'ok' => $t('OK'),
    'partial' => $t('Parziale'),
    'failed' => $t('Fallita'),
    'skipped' => $t('Saltata'),
];
$healthStatusLabels = [
    'ok' => $t('OK'),
    'warning' => $t('Attenzione'),
    'critical' => $t('Critico'),
    'unknown' => 'N/A',
];
$healthBadgeClass = static function (string $status): string {
    return match ($status) {
        'ok' => 'badge-up',
        'warning' => 'badge-health-warning',
        'critical' => 'badge-down',
        default => 'badge-health-unknown',
    };
};

$formatDate = static function ($raw, string $empty = '—'): string {
    $value = trim((string)($raw ?? ''));
    if ($value === '') {
        return $empty;
    }
    try {
        $dt = (new DateTimeImmutable($value, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('UTC'));
    } catch (Throwable $e) {
        return str_replace('T', ' ', $value);
    }
    $months = LangTools::locale() === 'it'
        ? [1 => 'gen', 2 => 'feb', 3 => 'mar', 4 => 'apr', 5 => 'mag', 6 => 'giu', 7 => 'lug', 8 => 'ago', 9 => 'set', 10 => 'ott', 11 => 'nov', 12 => 'dic']
        : [1 => 'Jan', 2 => 'Feb', 3 => 'Mar', 4 => 'Apr', 5 => 'May', 6 => 'Jun', 7 => 'Jul', 8 => 'Aug', 9 => 'Sep', 10 => 'Oct', 11 => 'Nov', 12 => 'Dec'];
    $month = $months[(int)$dt->format('n')] ?? $dt->format('M');
    if (LangTools::locale() === 'it') {
        return $dt->format('d') . ' ' . $month . ' ' . $dt->format('Y, H:i') . ' UTC';
    }
    return $month . ' ' . $dt->format('j') . ', ' . $dt->format('Y, H:i') . ' UTC';
};

$formatDuration = static function ($durationMs): string {
    if ($durationMs === null) {
        return '—';
    }
    $ms = max(0, (int)$durationMs);
    if ($ms < 1000) {
        return $ms . ' ms';
    }
    return number_format($ms / 1000, 2) . ' s';
};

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

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    $csrfValid = SessionAuth::verifyCsrf((string)($_POST['csrf_token'] ?? ''));

    if (!$csrfValid) {
        $flashError = $t('CSRF token non valido. Ricarica la pagina e riprova.');
    } elseif ($action === 'run_update_check') {
        if (!$canWriteUpdates) {
            $flashError = $t('Non hai i permessi per avviare il controllo aggiornamenti.');
        } else {
            $res = $api->request('POST', 'system/update/check');
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Controllo aggiornamenti richiesto in background. Ricarica tra qualche secondo per vedere l\'esito.');
            } else {
                $flashError = $t('Errore avvio controllo aggiornamenti: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif (!$canWriteRetention) {
        $flashError = $t('Non hai i permessi di scrittura sulla Data Retention.');
    } elseif ($action === 'update_policy') {
        $policyId = (int)($_POST['policy_id'] ?? 0);
        $rawDays = (int)($_POST['raw_retention_days'] ?? 0);
        $rollupRaw = trim((string)($_POST['rollup_retention_days'] ?? ''));
        $rollupDays = $rollupRaw !== '' ? (int)$rollupRaw : null;
        $policyMode = (string)($_POST['mode'] ?? 'delete');
        $batchSize = (int)($_POST['batch_size'] ?? 0);
        $enabled = isset($_POST['enabled']);

        if ($policyId <= 0) {
            $flashError = $t('Policy retention non valida.');
        } elseif ($rawDays < 1 || $rawDays > 3650) {
            $flashError = $t('Giorni di retention raw non validi (1-3650).');
        } elseif ($rollupDays !== null && ($rollupDays < 1 || $rollupDays > 3650)) {
            $flashError = $t('Giorni di retention rollup non validi (1-3650).');
        } elseif (!in_array($policyMode, ['delete', 'rollup_then_delete'], true)) {
            $flashError = $t('Modalità di retention non valida.');
        } elseif ($batchSize < 1 || $batchSize > 100000) {
            $flashError = $t('Dimensione batch non valida (1-100000).');
        } else {
            $res = $api->request('PATCH', "retention/policies/{$policyId}", [
                'raw_retention_days' => $rawDays,
                'rollup_retention_days' => $policyMode === 'rollup_then_delete' ? $rollupDays : null,
                'mode' => $policyMode,
                'batch_size' => $batchSize,
                'enabled' => $enabled,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Policy retention aggiornata.');
            } else {
                $flashError = $t('Errore aggiornamento policy retention: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($action === 'dry_run') {
        $policyId = (int)($_POST['policy_id'] ?? 0);
        $body = ['policy_id' => $policyId > 0 ? $policyId : null];
        $res = $api->request('POST', 'retention/dry-run', $body);
        if (!empty($res['ok']) && is_array($res['data'])) {
            $dryRunPreview = $res['data'];
            $flashSuccess = $t('Dry-run retention completato.');
        } else {
            $flashError = $t('Errore dry-run retention: {error}', [
                'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
            ]);
        }
    } elseif ($action === 'run_now') {
        $policyId = (int)($_POST['policy_id'] ?? 0);
        $body = ['policy_id' => $policyId > 0 ? $policyId : null];
        $res = $api->request('POST', 'retention/run', $body);
        if (!empty($res['ok'])) {
            $flashSuccess = $t('Esecuzione retention avviata in background. Ricarica tra qualche secondo per vedere l\'esito.');
        } else {
            $flashError = $t('Errore avvio esecuzione retention: {error}', [
                'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
            ]);
        }
    }
}

$policies = [];
$runs = [];
$telemetry = [];
if ($canReadRetention) {
    $policiesRes = $api->request('GET', 'retention/policies');
    $policies = (!empty($policiesRes['ok']) && is_array($policiesRes['data'])) ? $policiesRes['data'] : [];
    $runsRes = $api->request('GET', 'retention/runs?limit=20');
    $runs = (!empty($runsRes['ok']) && is_array($runsRes['data'])) ? $runsRes['data'] : [];
    $telemetryRes = $api->request('GET', 'retention/telemetry');
    $telemetry = (!empty($telemetryRes['ok']) && is_array($telemetryRes['data'])) ? $telemetryRes['data'] : [];
    $workersRes = $api->request('GET', 'retention/worker-heartbeats');
    $workerHeartbeats = (!empty($workersRes['ok']) && is_array($workersRes['data']['items'] ?? null))
        ? $workersRes['data']['items']
        : [];
} else {
    $workerHeartbeats = [];
}
$updateStatus = [];
if ($canReadUpdates) {
    $updateRes = $api->request('GET', 'system/update');
    $updateStatus = (!empty($updateRes['ok']) && is_array($updateRes['data'])) ? $updateRes['data'] : [];
}
$dbTelemetry = is_array($telemetry['database'] ?? null) ? $telemetry['database'] : [];
$diskTelemetry = is_array($telemetry['disk'] ?? null) ? $telemetry['disk'] : [];
$overallTelemetryStatus = strtolower((string)($telemetry['overall_status'] ?? 'unknown'));
if (!isset($healthStatusLabels[$overallTelemetryStatus])) {
    $overallTelemetryStatus = 'unknown';
}
$dbTelemetryStatus = strtolower((string)($dbTelemetry['status'] ?? 'unknown'));
if (!isset($healthStatusLabels[$dbTelemetryStatus])) {
    $dbTelemetryStatus = 'unknown';
}
$diskTelemetryStatus = strtolower((string)($diskTelemetry['status'] ?? 'unknown'));
if (!isset($healthStatusLabels[$diskTelemetryStatus])) {
    $diskTelemetryStatus = 'unknown';
}
$telemetryCache = is_array($telemetry['cache'] ?? null) ? $telemetry['cache'] : [];
?>
<div id="systemHealthPage">
  <div class="card">
    <div class="section-header-between">
      <div>
        <h2 style="margin:0;"><?= $esc($t('System Health')) ?></h2>
        <p class="muted" style="margin:4px 0 0;">
          <?= $esc($t('Area amministrativa per la salute del sistema, la retention dati e il controllo degli aggiornamenti.')) ?>
        </p>
      </div>
      <?php if ($canReadRetention && $canWriteRetention && $policies): ?>
        <div class="toolbar-row" style="margin:0;">
          <form method="post" class="inline-form">
            <input type="hidden" name="action" value="dry_run">
            <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
            <button type="submit" class="btn btn-sm"><?= $esc($t('Dry-run tutte')) ?></button>
          </form>
          <form method="post" class="inline-form"
                data-confirm="<?= $esc($t('Avviare ora l\'esecuzione della retention? Le righe oltre le soglie saranno eliminate a batch in background.')) ?>">
            <input type="hidden" name="action" value="run_now">
            <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
            <button type="submit" class="btn btn-sm btn-primary"><?= $esc($t('Esegui ora')) ?></button>
          </form>
        </div>
      <?php endif; ?>
    </div>
  </div>


  <?php if ($canReadUpdates): ?>
    <?php
      $uEnabled = !empty($updateStatus['enabled']);
      $uStatus = strtolower((string)($updateStatus['status'] ?? 'unknown'));
      $uStatusLabel = match ($uStatus) {
          'ok' => $t('OK'),
          'error' => $t('In errore'),
          default => $t('Sconosciuto'),
      };
      $uStatusBadge = match ($uStatus) {
          'ok' => 'badge-up',
          'error' => 'badge-down',
          default => 'badge-health-unknown',
      };
      $uCurrent = ltrim((string)($updateStatus['current_version'] ?? ''), 'vV');
      $uLatest = ltrim((string)($updateStatus['latest_version'] ?? ''), 'vV');
      $uAvailable = !empty($updateStatus['update_available']);
      $uDismissed = !empty($updateStatus['dismissed']);
      $uStale = !empty($updateStatus['is_stale']);
      $uReleaseUrl = (string)($updateStatus['release_url'] ?? '');
      if (!str_starts_with($uReleaseUrl, 'https://github.com/')) {
          $uReleaseUrl = '';
      }
      $uCheckedAt = $updateStatus['checked_at'] ?? null;
    ?>
    <div class="card system-update-card" id="systemUpdateStatus">
      <div class="section-header-between">
        <div>
          <h3 style="margin:0;"><?= $esc($t('Controllo aggiornamenti di sistema')) ?></h3>
          <p class="muted" style="margin:4px 0 0;">
            <?= $esc($t('Verifica versioni disponibili su GitHub tramite cache del worker CLI; nessuna chiamata esterna avviene dalle pagine web.')) ?>
          </p>
        </div>
        <div class="toolbar-row" style="margin:0;">
          <span class="badge <?= $esc($uStatusBadge) ?>"><?= $esc($uStatusLabel) ?></span>
          <?php if ($uEnabled && $canWriteUpdates): ?>
            <form method="post" class="inline-form">
              <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
              <button type="submit" name="action" value="run_update_check" class="btn btn-sm btn-primary">
                <?= $esc($t('Controlla ora')) ?>
              </button>
            </form>
          <?php endif; ?>
        </div>
      </div>

      <?php if (!$uEnabled): ?>
        <p class="muted"><?= $esc($t('Controllo aggiornamenti disabilitato dalla configurazione.')) ?></p>
      <?php elseif (!$updateStatus): ?>
        <p class="muted"><?= $esc($t('Stato aggiornamenti non disponibile.')) ?></p>
      <?php else: ?>
        <div class="update-status-grid">
          <div class="update-status-item">
            <span class="muted"><?= $esc($t('Versione corrente')) ?></span>
            <strong class="tabular-nums">v<?= $esc($uCurrent) ?></strong>
          </div>
          <div class="update-status-item">
            <span class="muted"><?= $esc($t('Ultima versione')) ?></span>
            <strong class="tabular-nums"><?= $uLatest !== '' ? 'v' . $esc($uLatest) : '—' ?></strong>
          </div>
          <div class="update-status-item">
            <span class="muted"><?= $esc($t('Ultimo controllo')) ?></span>
            <span class="tabular-nums"><?= $esc($formatDate($uCheckedAt, $t('Mai eseguito'))) ?></span>
          </div>
          <div class="update-status-item">
            <span class="muted"><?= $esc($t('Repository')) ?></span>
            <span><?= $esc((string)($updateStatus['repo'] ?? '')) ?> · <?= $esc((string)($updateStatus['channel'] ?? '')) ?></span>
          </div>
        </div>

        <div class="update-status-result">
          <?php if ($uAvailable): ?>
            <span class="badge badge-up"><?= $esc($t('Aggiornamento disponibile')) ?></span>
            <span class="muted"><?= $esc($t('Notifica mostrata al prossimo login finché non viene ignorata.')) ?></span>
            <?php if ($uDismissed): ?>
              <span class="muted">· <?= $esc($t('Notifica archiviata per questa versione.')) ?></span>
            <?php endif; ?>
          <?php elseif ($uStatus === 'ok'): ?>
            <span class="badge badge-up"><?= $esc($t('Nessun aggiornamento disponibile')) ?></span>
          <?php endif; ?>
          <?php if ($uStale): ?>
            <span class="badge badge-health-warning"><?= $esc($t('Cache scaduta')) ?></span>
          <?php endif; ?>
          <?php if ($uReleaseUrl !== ''): ?>
            <a href="<?= $esc($uReleaseUrl) ?>" target="_blank" rel="noopener noreferrer">
              <?= $esc($t('Apri release su GitHub')) ?>
            </a>
          <?php endif; ?>
        </div>
        <?php if (!empty($updateStatus['last_error'])): ?>
          <p class="alert alert-err" style="margin-top:10px;"><?= $esc((string)$updateStatus['last_error']) ?></p>
        <?php endif; ?>
        <div class="muted update-status-meta tabular-nums">
          <?= $esc($t('TTL cache')) ?>: <?= (int)($updateStatus['ttl_hours'] ?? 0) ?> h
          · <?= $esc($t('Notifica utente')) ?>: <?= $uDismissed ? $esc($t('Archiviata')) : $esc($t('Mostrata')) ?>
        </div>
      <?php endif; ?>
    </div>
  <?php endif; ?>

    <?php if ($canReadRetention): ?>
  <?php
    $workerStateLabels = [
        'ok' => $t('OK'),
        'error' => $t('In errore'),
        'stale' => $t('Non aggiornato'),
        'missing' => $t('Mancante'),
    ];
    $workerStateClasses = [
        'ok' => 'badge-up',
        'error' => 'badge-health-warning',
        'stale' => 'badge-down',
        'missing' => 'badge-down',
    ];
  ?>
  <div class="card retention-workers-card" id="workerHeartbeats">
    <div class="section-header-between">
      <div>
        <h3 style="margin:0;"><?= $esc($t('Worker Heartbeat')) ?></h3>
        <p class="muted" style="margin:4px 0 0;">
          <?= $esc($t('Stato dei loop background: heartbeat, ultima esecuzione, errori e staleness.')) ?>
        </p>
      </div>
      <span class="badge"><?= count($workerHeartbeats) ?> worker</span>
    </div>
    <?php if (!$workerHeartbeats): ?>
      <div class="hdt-empty-state">
        <p class="muted"><?= $esc($t('Nessun heartbeat worker registrato.')) ?></p>
      </div>
    <?php else: ?>
      <div class="retention-table-wrap">
        <table class="retention-runs-table worker-heartbeat-table">
          <thead>
            <tr>
              <th><?= $esc($t('Worker')) ?></th>
              <th><?= $esc($t('Stato')) ?></th>
              <th><?= $esc($t('Ultima esecuzione')) ?></th>
              <th><?= $esc($t('Ultimo OK')) ?></th>
              <th><?= $esc($t('Durata')) ?></th>
              <th><?= $esc($t('Processati')) ?></th>
              <th><?= $esc($t('Errore')) ?></th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($workerHeartbeats as $wh): ?>
              <?php
                $whState = strtolower((string)($wh['state'] ?? 'missing'));
                if (!isset($workerStateLabels[$whState])) {
                    $whState = 'missing';
                }
                $whStaleAfter = (int)($wh['stale_after_seconds'] ?? 0);
                $whError = trim((string)($wh['last_error'] ?? ''));
              ?>
              <tr data-worker-name="<?= $esc((string)($wh['worker_name'] ?? '')) ?>" data-worker-state="<?= $esc($whState) ?>">
                <td>
                  <strong><?= $esc((string)($wh['worker_name'] ?? '—')) ?></strong>
                  <?php if (!empty($wh['pid'])): ?>
                    <span class="muted tabular-nums">pid <?= (int)$wh['pid'] ?></span>
                  <?php endif; ?>
                </td>
                <td>
                  <span class="badge <?= $esc($workerStateClasses[$whState] ?? '') ?>">
                    <?= $esc($workerStateLabels[$whState] ?? $whState) ?>
                  </span>
                  <?php if ($whStaleAfter > 0): ?>
                    <span class="muted tabular-nums">≤ <?= $whStaleAfter ?>s</span>
                  <?php endif; ?>
                </td>
                <td class="tabular-nums"><?= $esc($formatDate($wh['last_run_at'] ?? null, '—')) ?></td>
                <td class="tabular-nums"><?= $esc($formatDate($wh['last_ok_at'] ?? null, '—')) ?></td>
                <td class="tabular-nums"><?= $esc($formatDuration($wh['duration_ms'] ?? null)) ?></td>
                <td class="tabular-nums"><?= (int)($wh['processed_count'] ?? 0) ?></td>
                <td class="muted worker-heartbeat-error" title="<?= $esc($whError) ?>">
                  <?= $esc($whError !== '' ? mb_strimwidth($whError, 0, 120, '…', 'UTF-8') : '—') ?>
                </td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php endif; ?>
  </div>

  <div class="card retention-telemetry-card" id="retentionTelemetry">
    <div class="section-header-between">
      <div>
        <h3 style="margin:0;"><?= $esc($t('Database & Disk Health')) ?></h3>
        <p class="muted" style="margin:4px 0 0;">
          <?= $esc($t('Telemetria di dimensione database e spazio disco con cache TTL breve; i valori non disponibili sono mostrati come N/A.')) ?>
        </p>
      </div>
      <div class="retention-telemetry-summary">
        <span class="badge <?= $esc($healthBadgeClass($overallTelemetryStatus)) ?>">
          <?= $esc($healthStatusLabels[$overallTelemetryStatus]) ?>
        </span>
        <span class="muted">
          <?= $esc($t('Aggiornato')) ?>:
          <span class="tabular-nums"><?= $esc($formatDate($telemetry['collected_at'] ?? null, 'N/A')) ?></span>
        </span>
        <?php if ($telemetryCache): ?>
          <span class="muted tabular-nums">
            <?= $esc($t('Cache')) ?>: <?= (float)($telemetryCache['age_seconds'] ?? 0) ?> s /
            <?= (int)($telemetryCache['ttl_seconds'] ?? 0) ?> s
            <?= !empty($telemetryCache['cached']) ? '· ' . $esc($t('da cache')) : '' ?>
          </span>
        <?php endif; ?>
      </div>
    </div>

    <div class="retention-telemetry-grid">
      <section class="retention-telemetry-panel">
        <div class="retention-telemetry-panel-head">
          <h4><?= $esc($t('Database')) ?></h4>
          <span class="badge <?= $esc($healthBadgeClass($dbTelemetryStatus)) ?>">
            <?= $esc($healthStatusLabels[$dbTelemetryStatus]) ?>
          </span>
        </div>
        <?php if (!empty($dbTelemetry['available'])): ?>
          <?php
            $dbSizeBytes = $dbTelemetry['size_bytes'] ?? null;
            $dbTrend = is_array($dbTelemetry['trend'] ?? null) ? $dbTelemetry['trend'] : [];
            $dbThresholds = is_array($dbTelemetry['thresholds'] ?? null) ? $dbTelemetry['thresholds'] : [];
            $dbTopTables = is_array($dbTelemetry['top_tables'] ?? null) ? $dbTelemetry['top_tables'] : [];
          ?>
          <div class="retention-telemetry-big tabular-nums"><?= $esc($formatBytes($dbSizeBytes)) ?></div>
          <div class="retention-telemetry-kv">
            <span><?= $esc($t('Dati')) ?>: <strong class="tabular-nums"><?= $esc($formatBytes($dbTelemetry['data_bytes'] ?? null)) ?></strong></span>
            <span><?= $esc($t('Indici')) ?>: <strong class="tabular-nums"><?= $esc($formatBytes($dbTelemetry['index_bytes'] ?? null)) ?></strong></span>
            <span title="DATA_FREE"><?= $esc($t('Spazio recuperabile')) ?>: <strong class="tabular-nums"><?= $esc($formatBytes($dbTelemetry['free_bytes'] ?? null)) ?></strong></span>
            <span><?= $esc($t('Tabelle')) ?>: <strong class="tabular-nums"><?= (int)($dbTelemetry['table_count'] ?? 0) ?></strong></span>
          </div>
          <div class="retention-telemetry-trend muted">
            <?= $esc($t('Tendenza')) ?>:
            <?php if (!empty($dbTrend['available'])): ?>
              <?php
                $trendDir = (string)($dbTrend['direction'] ?? 'stable');
                $trendLabel = match ($trendDir) {
                    'up' => $t('In crescita'),
                    'down' => $t('In calo'),
                    default => $t('Stabile'),
                };
                $trendDelta = (int)($dbTrend['delta_bytes'] ?? 0);
                $trendSign = $trendDelta > 0 ? '+' : ($trendDelta < 0 ? '-' : '');
                $trendPct = $dbTrend['delta_percent'] ?? null;
                $trendPerHour = $dbTrend['bytes_per_hour'] ?? null;
              ?>
              <span class="tabular-nums">
                <?= $esc($trendLabel) ?>:
                <?= $esc($trendSign . $formatBytes(abs($trendDelta))) ?>
                <?php if ($trendPct !== null): ?>(<?= $esc(($trendDelta > 0 ? '+' : '') . number_format((float)$trendPct, 2)) ?>%)<?php endif; ?>
                <?php if ($trendPerHour !== null): ?> · <?= $esc(($trendPerHour > 0 ? '+' : '') . $formatBytes(abs((float)$trendPerHour))) ?>/h<?php endif; ?>
              </span>
            <?php else: ?>
              <span>N/A</span>
            <?php endif; ?>
          </div>
          <div class="retention-telemetry-thresholds muted tabular-nums">
            <?= $esc($t('Soglie')) ?>: <?= $esc($t('Attenzione')) ?> <?= (float)($dbThresholds['warning_gb'] ?? 0) ?> GB ·
            <?= $esc($t('Critico')) ?> <?= (float)($dbThresholds['critical_gb'] ?? 0) ?> GB
          </div>
          <h5><?= $esc($t('Top tabelle')) ?></h5>
          <?php if (!$dbTopTables): ?>
            <p class="muted">N/A</p>
          <?php else: ?>
            <div class="retention-table-wrap retention-top-tables-wrap">
              <table class="retention-top-tables-table">
                <thead>
                  <tr>
                    <th><?= $esc($t('Tabella')) ?></th>
                    <th><?= $esc($t('Dimensione')) ?></th>
                    <th>DATA_FREE</th>
                    <th>% DB</th>
                  </tr>
                </thead>
                <tbody>
                  <?php foreach ($dbTopTables as $topTable): ?>
                    <tr>
                      <td><code><?= $esc((string)($topTable['table_name'] ?? '')) ?></code></td>
                      <td class="tabular-nums"><?= $esc($formatBytes($topTable['size_bytes'] ?? null)) ?></td>
                      <td class="tabular-nums"><?= $esc($formatBytes($topTable['free_bytes'] ?? null)) ?></td>
                      <td class="tabular-nums"><?= $esc(number_format((float)($topTable['percent_of_db'] ?? 0), 1)) ?>%</td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          <?php endif; ?>
        <?php else: ?>
          <div class="retention-na">
            <strong>N/A</strong>
            <span class="muted"><?= $esc($t('Metriche database non disponibili (permessi information_schema, dialetto non supportato o errore di lettura).')) ?></span>
          </div>
        <?php endif; ?>
      </section>

      <section class="retention-telemetry-panel">
        <div class="retention-telemetry-panel-head">
          <h4><?= $esc($t('Spazio disco')) ?></h4>
          <span class="badge <?= $esc($healthBadgeClass($diskTelemetryStatus)) ?>">
            <?= $esc($healthStatusLabels[$diskTelemetryStatus]) ?>
          </span>
        </div>
        <?php
          $diskThresholds = is_array($diskTelemetry['thresholds'] ?? null) ? $diskTelemetry['thresholds'] : [];
          $diskMounts = is_array($diskTelemetry['mounts'] ?? null) ? $diskTelemetry['mounts'] : [];
          $diskUnavailable = is_array($diskTelemetry['unavailable'] ?? null) ? $diskTelemetry['unavailable'] : [];
        ?>
        <div class="retention-telemetry-thresholds muted tabular-nums">
          <?= $esc($t('Soglie')) ?>: <?= $esc($t('Attenzione')) ?> &lt; <?= (float)($diskThresholds['warning_free_percent'] ?? 0) ?>% /
          <?= (float)($diskThresholds['warning_free_gb'] ?? 0) ?> GB ·
          <?= $esc($t('Critico')) ?> &lt; <?= (float)($diskThresholds['critical_free_percent'] ?? 0) ?>% /
          <?= (float)($diskThresholds['critical_free_gb'] ?? 0) ?> GB
        </div>
        <?php if ($diskMounts): ?>
          <div class="retention-mount-list">
            <?php foreach ($diskMounts as $mount): ?>
              <?php
                $mountStatus = strtolower((string)($mount['status'] ?? 'unknown'));
                if (!isset($healthStatusLabels[$mountStatus])) {
                    $mountStatus = 'unknown';
                }
                $freePercent = max(0.0, min(100.0, (float)($mount['free_percent'] ?? 0)));
                $usedPercent = max(0.0, min(100.0, (float)($mount['used_percent'] ?? 0)));
                $mountLabels = is_array($mount['label_texts'] ?? null)
                    ? $mount['label_texts']
                    : (is_array($mount['labels'] ?? null) ? $mount['labels'] : []);
              ?>
              <div class="retention-mount-row">
                <div class="retention-mount-head">
                  <strong><?= $esc(implode(' · ', array_map('strval', $mountLabels))) ?></strong>
                  <span class="badge <?= $esc($healthBadgeClass($mountStatus)) ?>"><?= $esc($healthStatusLabels[$mountStatus]) ?></span>
                </div>
                <div class="muted"><code><?= $esc((string)($mount['mount'] ?? 'N/A')) ?></code></div>
                <div class="retention-disk-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100"
                     aria-valuenow="<?= $esc(number_format($usedPercent, 1)) ?>"
                     aria-label="<?= $esc($t('Utilizzo disco')) ?>">
                  <span style="width: <?= $esc(number_format($usedPercent, 1)) ?>%;"></span>
                </div>
                <div class="retention-mount-meta tabular-nums muted">
                  <?= $esc($t('Libero')) ?>: <strong><?= $esc($formatBytes($mount['free_bytes'] ?? null)) ?></strong> /
                  <?= $esc($formatBytes($mount['total_bytes'] ?? null)) ?>
                  (<?= $esc(number_format($freePercent, 1)) ?>%)
                  · <?= $esc($t('Usato')) ?>: <?= $esc(number_format($usedPercent, 1)) ?>%
                </div>
              </div>
            <?php endforeach; ?>
          </div>
        <?php else: ?>
          <div class="retention-na">
            <strong>N/A</strong>
            <span class="muted"><?= $esc($t('Metriche spazio disco non disponibili (permessi o mount non accessibili).')) ?></span>
          </div>
        <?php endif; ?>
        <?php if ($diskUnavailable): ?>
          <ul class="retention-unavailable-list">
            <?php foreach ($diskUnavailable as $unavailable): ?>
              <li>
                <strong><?= $esc((string)($unavailable['label_text'] ?? $unavailable['label'] ?? 'N/A')) ?></strong>:
                <span class="muted">N/A</span>
              </li>
            <?php endforeach; ?>
          </ul>
        <?php endif; ?>
      </section>
    </div>
  </div>

  <?php if (is_array($dryRunPreview)): ?>
    <?php $previewDatasets = is_array($dryRunPreview['datasets'] ?? null) ? $dryRunPreview['datasets'] : []; ?>
    <div class="card retention-preview" id="retentionDryRunPreview">
      <div class="section-header-between">
        <div>
          <h3 style="margin:0;"><?= $esc($t('Anteprima Dry-run')) ?></h3>
          <p class="muted" style="margin:4px 0 0;">
            <?= $esc($formatDate($dryRunPreview['started_at'] ?? null)) ?> ·
            <?= $esc($t('Durata')) ?>: <span class="tabular-nums"><?= $esc($formatDuration($dryRunPreview['duration_ms'] ?? null)) ?></span>
          </p>
        </div>
        <span class="badge <?= ($dryRunPreview['status'] ?? '') === 'ok' ? 'badge-up' : (($dryRunPreview['status'] ?? '') === 'failed' ? 'badge-down' : '') ?>">
          <?= $esc($statusLabels[(string)($dryRunPreview['status'] ?? '')] ?? (string)($dryRunPreview['status'] ?? '')) ?>
        </span>
      </div>
      <div class="retention-table-wrap">
        <table class="retention-preview-table">
          <thead>
            <tr>
              <th><?= $esc($t('Dataset')) ?></th>
              <th><?= $esc($t('Modalità')) ?></th>
              <th><?= $esc($t('Cutoff raw')) ?></th>
              <th><?= $esc($t('Righe stimate')) ?></th>
              <th><?= $esc($t('Bucket rollup stimati')) ?></th>
              <th><?= $esc($t('Rollup da eliminare')) ?></th>
              <th><?= $esc($t('Stato')) ?></th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($previewDatasets as $pd): ?>
              <?php
                $pdKey = (string)($pd['dataset_key'] ?? '');
                $pdStatus = (string)($pd['status'] ?? '');
              ?>
              <tr>
                <td>
                  <strong><?= $esc($datasetLabels[$pdKey] ?? (string)($pd['dataset_label'] ?? $pdKey)) ?></strong>
                  <div class="muted"><code><?= $esc($pdKey) ?></code></div>
                </td>
                <td><?= $esc($modeLabels[(string)($pd['mode'] ?? '')] ?? (string)($pd['mode'] ?? '')) ?></td>
                <td class="tabular-nums"><?= $esc($formatDate($pd['cutoff'] ?? null)) ?></td>
                <td class="tabular-nums"><?= (int)($pd['estimated_rows'] ?? 0) ?></td>
                <td class="tabular-nums"><?= $pd['estimated_rollup_buckets'] !== null ? (int)$pd['estimated_rollup_buckets'] : '—' ?></td>
                <td class="tabular-nums"><?= $pd['estimated_rollup_delete_rows'] !== null ? (int)$pd['estimated_rollup_delete_rows'] : '—' ?></td>
                <td>
                  <span class="badge <?= $pdStatus === 'ok' ? 'badge-up' : ($pdStatus === 'failed' ? 'badge-down' : '') ?>">
                    <?= $esc($statusLabels[$pdStatus] ?? $pdStatus) ?>
                  </span>
                  <?php if (!empty($pd['error'])): ?>
                    <div class="muted retention-error-text"><?= $esc((string)$pd['error']) ?></div>
                  <?php endif; ?>
                </td>
              </tr>
            <?php endforeach; ?>
            <?php if (!$previewDatasets): ?>
              <tr><td colspan="7" class="muted"><?= $esc($t('Nessun dataset elaborato nel dry-run.')) ?></td></tr>
            <?php endif; ?>
          </tbody>
        </table>
      </div>
      <?php if (!empty($dryRunPreview['error_message'])): ?>
        <p class="alert alert-err" style="margin-top:12px;"><?= $esc((string)$dryRunPreview['error_message']) ?></p>
      <?php endif; ?>
    </div>
  <?php endif; ?>

  <div class="card">
    <div class="section-header-between">
      <div>
        <h3 style="margin:0;"><?= $esc($t('Data Retention')) ?></h3>
        <p class="muted" style="margin:4px 0 0;">
          <?= $esc($t('Le policy vengono eseguite dal worker CLI in batch; il dry-run calcola solo una stima senza cancellare dati.')) ?>
        </p>
      </div>
    </div>

    <?php if (!$policies): ?>
      <div class="hdt-empty-state">
        <p class="muted"><?= $esc($t('Nessuna policy di retention configurata.')) ?></p>
      </div>
    <?php else: ?>
      <div class="retention-policy-list">
        <?php foreach ($policies as $policy): ?>
          <?php
            $pid = (int)($policy['id'] ?? 0);
            $pKey = (string)($policy['dataset_key'] ?? '');
            $pLabel = $datasetLabels[$pKey] ?? (string)($policy['dataset_label'] ?? $pKey);
            $pSupportsRollup = !empty($policy['supports_rollup']);
            $pMode = (string)($policy['mode'] ?? 'delete');
            $pEnabled = !empty($policy['enabled']);
            $pRawDays = (int)($policy['raw_retention_days'] ?? 0);
            $pRollupDays = $policy['rollup_retention_days'] ?? null;
            $pBatchSize = (int)($policy['batch_size'] ?? 5000);
            $pLastStatus = (string)($policy['last_status'] ?? '');
            $pLastRun = $policy['last_run_at'] ?? null;
            $pLastDeleted = (int)($policy['last_deleted_rows'] ?? 0);
          ?>
          <?php if ($canWriteRetention): ?>
            <form method="post" class="retention-policy-card">
              <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
              <input type="hidden" name="policy_id" value="<?= $pid ?>">
              <div class="retention-policy-head">
                <div>
                  <strong><?= $esc($pLabel) ?></strong>
                  <code><?= $esc($pKey) ?></code>
                </div>
                <label class="checkbox-inline">
                  <input type="checkbox" name="enabled" value="1" class="checkbox-auto" <?= $pEnabled ? 'checked' : '' ?>>
                  <span><?= $esc($t('Abilitata')) ?></span>
                </label>
              </div>
              <div class="retention-policy-fields">
                <label><?= $esc($t('Retention raw (giorni)')) ?>
                  <input type="number" name="raw_retention_days" min="1" max="3650" required value="<?= $pRawDays ?>">
                </label>
                <label><?= $esc($t('Modalità')) ?>
                  <select name="mode">
                    <option value="delete" <?= $pMode === 'delete' ? 'selected' : '' ?>><?= $esc($modeLabels['delete']) ?></option>
                    <?php if ($pSupportsRollup): ?>
                      <option value="rollup_then_delete" <?= $pMode === 'rollup_then_delete' ? 'selected' : '' ?>><?= $esc($modeLabels['rollup_then_delete']) ?></option>
                    <?php endif; ?>
                  </select>
                </label>
                <label><?= $esc($t('Retention rollup (giorni)')) ?>
                  <input type="number" name="rollup_retention_days" min="1" max="3650"
                         value="<?= $pRollupDays !== null ? (int)$pRollupDays : '' ?>"
                         placeholder="—" <?= $pSupportsRollup ? '' : 'disabled' ?>>
                </label>
                <label><?= $esc($t('Dimensione batch')) ?>
                  <input type="number" name="batch_size" min="1" max="100000" required value="<?= $pBatchSize ?>">
                </label>
              </div>
              <div class="retention-policy-meta muted">
                <?= $esc($t('Ultima esecuzione')) ?>: <span class="tabular-nums"><?= $esc($formatDate($pLastRun)) ?></span>
                · <?= $esc($t('Stato')) ?>:
                <?php if ($pLastStatus !== ''): ?>
                  <span class="badge <?= $pLastStatus === 'ok' ? 'badge-up' : (in_array($pLastStatus, ['failed'], true) ? 'badge-down' : '') ?>">
                    <?= $esc($statusLabels[$pLastStatus] ?? $pLastStatus) ?>
                  </span>
                <?php else: ?>
                  <span class="muted">—</span>
                <?php endif; ?>
                · <?= $esc($t('Righe eliminate')) ?>: <span class="tabular-nums"><?= $pLastDeleted ?></span>
              </div>
              <div class="retention-actions">
                <button type="submit" name="action" value="update_policy" class="btn btn-sm btn-primary">
                  <?= $esc($t('Salva')) ?>
                </button>
                <button type="submit" name="action" value="dry_run" class="btn btn-sm">
                  <?= $esc($t('Dry-run')) ?>
                </button>
                <?php if ($pEnabled): ?>
                  <button type="submit" name="action" value="run_now" class="btn btn-sm"
                          data-confirm="<?= $esc($t('Avviare ora l\'esecuzione della retention per il dataset {dataset}?', ['dataset' => $pKey])) ?>">
                    <?= $esc($t('Esegui ora')) ?>
                  </button>
                <?php endif; ?>
              </div>
            </form>
          <?php else: ?>
            <div class="retention-policy-card">
              <div class="retention-policy-head">
                <div>
                  <strong><?= $esc($pLabel) ?></strong>
                  <code><?= $esc($pKey) ?></code>
                </div>
                <span class="badge <?= $pEnabled ? 'badge-up' : 'badge-down' ?>">
                  <?= $esc($pEnabled ? $t('Abilitata') : $t('Disabilitata')) ?>
                </span>
              </div>
              <div class="retention-policy-meta muted">
                <?= $esc($t('Retention raw (giorni)')) ?>: <span class="tabular-nums"><?= $pRawDays ?></span>
                · <?= $esc($t('Retention rollup (giorni)')) ?>: <span class="tabular-nums"><?= $pRollupDays !== null ? (int)$pRollupDays : '—' ?></span>
                · <?= $esc($t('Modalità')) ?>: <?= $esc($modeLabels[$pMode] ?? $pMode) ?>
                · <?= $esc($t('Dimensione batch')) ?>: <span class="tabular-nums"><?= $pBatchSize ?></span>
              </div>
            </div>
          <?php endif; ?>
        <?php endforeach; ?>
      </div>
    <?php endif; ?>
  </div>

  <div class="card">
    <h3><?= $esc($t('Storico esecuzioni retention')) ?></h3>
    <?php if (!$runs): ?>
      <div class="hdt-empty-state">
        <p class="muted"><?= $esc($t('Nessuna esecuzione retention registrata.')) ?></p>
      </div>
    <?php else: ?>
      <div class="retention-table-wrap">
        <table class="retention-runs-table">
          <thead>
            <tr>
              <th><?= $esc($t('Inizio')) ?></th>
              <th><?= $esc($t('Fine')) ?></th>
              <th><?= $esc($t('Stato')) ?></th>
              <th>Dry-run</th>
              <th><?= $esc($t('Durata')) ?></th>
              <th><?= $esc($t('Dettaglio')) ?></th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($runs as $run): ?>
              <?php
                $rId = (int)($run['id'] ?? 0);
                $rStatus = (string)($run['status'] ?? 'running');
                $rDryRun = !empty($run['dry_run']);
                $rSummary = is_array($run['summary'] ?? null) ? $run['summary'] : [];
                $rDatasets = is_array($rSummary['datasets'] ?? null) ? $rSummary['datasets'] : [];
              ?>
              <tr>
                <td class="tabular-nums"><?= $esc($formatDate($run['started_at'] ?? null)) ?></td>
                <td class="tabular-nums"><?= $esc($formatDate($run['finished_at'] ?? null)) ?></td>
                <td>
                  <span class="badge <?= $rStatus === 'ok' ? 'badge-up' : ($rStatus === 'failed' ? 'badge-down' : '') ?>">
                    <?= $esc($statusLabels[$rStatus] ?? $rStatus) ?>
                  </span>
                </td>
                <td>
                  <span class="badge <?= $rDryRun ? '' : 'badge-up' ?>"><?= $esc($rDryRun ? $t('Sì') : $t('No')) ?></span>
                </td>
                <td class="tabular-nums"><?= $esc($formatDuration($run['duration_ms'] ?? null)) ?></td>
                <td>
                  <details class="retention-run-details">
                    <summary><?= $esc($t('Run #{id} — {n} dataset', ['id' => $rId, 'n' => count($rDatasets)])) ?></summary>
                    <?php if (!$rDatasets && empty($run['error_message'])): ?>
                      <p class="muted"><?= $esc($t('Nessun dettaglio disponibile.')) ?></p>
                    <?php endif; ?>
                    <?php if ($rDatasets): ?>
                      <ul class="retention-run-dataset-list">
                        <?php foreach ($rDatasets as $rd): ?>
                          <?php
                            $rdKey = (string)($rd['dataset_key'] ?? '');
                            $rdStatus = (string)($rd['status'] ?? '');
                          ?>
                          <li>
                            <strong><?= $esc($datasetLabels[$rdKey] ?? $rdKey) ?></strong>
                            <span class="badge <?= $rdStatus === 'ok' ? 'badge-up' : ($rdStatus === 'failed' ? 'badge-down' : '') ?>"><?= $esc($statusLabels[$rdStatus] ?? $rdStatus) ?></span>
                            <?php if ($rDryRun): ?>
                              · <?= $esc($t('Stimate')) ?>: <span class="tabular-nums"><?= (int)($rd['estimated_rows'] ?? 0) ?></span>
                              · <?= $esc($t('Bucket rollup stimati')) ?>: <span class="tabular-nums"><?= $rd['estimated_rollup_buckets'] !== null ? (int)$rd['estimated_rollup_buckets'] : '—' ?></span>
                              · <?= $esc($t('Rollup da eliminare')) ?>: <span class="tabular-nums"><?= $rd['estimated_rollup_delete_rows'] !== null ? (int)$rd['estimated_rollup_delete_rows'] : '—' ?></span>
                            <?php else: ?>
                              · <?= $esc($t('Eliminate')) ?>: <span class="tabular-nums"><?= (int)($rd['deleted_rows'] ?? 0) ?></span>
                              · <?= $esc($t('Bucket rollup')) ?>: <span class="tabular-nums"><?= (int)($rd['rolled_up_buckets'] ?? 0) ?></span>
                              · <?= $esc($t('Rollup eliminate')) ?>: <span class="tabular-nums"><?= (int)($rd['rollup_deleted_rows'] ?? 0) ?></span>
                            <?php endif; ?>
                            <?php if (!empty($rd['error'])): ?>
                              <div class="muted retention-error-text"><?= $esc((string)$rd['error']) ?></div>
                            <?php endif; ?>
                          </li>
                        <?php endforeach; ?>
                      </ul>
                    <?php endif; ?>
                    <?php if (!empty($run['error_message'])): ?>
                      <p class="alert alert-err" style="margin-top:8px;"><?= $esc((string)$run['error_message']) ?></p>
                    <?php endif; ?>
                  </details>
                </td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php endif; ?>
  </div>
  <?php endif; ?>
</div>
<script src="/js/system_health.js" defer></script>
