<?php
/**
 * Vista Report Esecutivi: generazione on-demand, storico, download e pianificazioni.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteReports = !empty($perms['reports']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);

$rangeOptions = ['15m', '1h', '24h', '7d', '30d'];
$formatOptions = ['html', 'pdf', 'json', 'csv'];
$cadenceOptions = ['manual', 'weekly', 'monthly', 'cron'];
$languageOptions = ['en', 'it'];
$currentLanguage = \Nidan\I18n\LangTools::locale();

$parseScopeSelection = static function (string $raw): ?array {
    $clean = trim($raw);
    if ($clean === '') {
        return ['global', null];
    }
    if (!str_contains($clean, ':')) {
        return null;
    }
    [$type, $idRaw] = explode(':', $clean, 2);
    $type = strtolower(trim($type));
    if (!in_array($type, ['site', 'network'], true) || !ctype_digit(trim($idRaw)) || (int)$idRaw <= 0) {
        return null;
    }
    return [$type, (int)$idRaw];
};

$parseTimeRange = static fn(string $raw): string => in_array($raw, ['15m', '1h', '24h', '7d', '30d'], true) ? $raw : '24h';
$parseFormat = static fn(string $raw): string => in_array($raw, ['html', 'pdf', 'json', 'csv'], true) ? $raw : 'pdf';
$parseCadence = static fn(string $raw): string => in_array($raw, ['manual', 'weekly', 'monthly', 'cron'], true) ? $raw : 'manual';
$parseLanguage = static fn(string $raw): string => $raw === 'it' ? 'it' : 'en';

$prefillScope = '';
$prefillSelection = $parseScopeSelection((string)($_GET['scope'] ?? ''));
if ($prefillSelection !== null) {
    [$prefillScopeType, $prefillScopeId] = $prefillSelection;
    $prefillScope = $prefillScopeType === 'global' ? '' : $prefillScopeType . ':' . (int)$prefillScopeId;
}
$prefillRange = $parseTimeRange((string)($_GET['range'] ?? '24h'));
$prefillFormat = $parseFormat((string)($_GET['format'] ?? 'pdf'));
$prefillLanguage = $parseLanguage((string)($_GET['language'] ?? $currentLanguage));
if (!empty($_GET['new']) && $activeModal === null) {
    $activeModal = 'modal-new-report';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $reportAction = (string)($_POST['report_action'] ?? '');
    if (!$canWriteReports) {
        $flashError = $t('Non hai i permessi di scrittura sui Report Esecutivi.');
    } elseif ($reportAction === 'create_report') {
        $scope = $parseScopeSelection((string)($_POST['scope'] ?? ''));
        if ($scope === null) {
            $flashError = $t('Perimetro report non valido.');
            $activeModal = 'modal-new-report';
        } else {
            [$scopeType, $scopeId] = $scope;
            $body = [
                'scope_type' => $scopeType,
                'scope_id' => $scopeId,
                'time_range' => $parseTimeRange((string)($_POST['time_range'] ?? '24h')),
                'format' => $parseFormat((string)($_POST['format'] ?? 'pdf')),
                'language' => $parseLanguage((string)($_POST['language'] ?? $currentLanguage)),
            ];
            $res = $api->request('POST', 'reports', $body);
            if (!empty($res['ok']) && is_array($res['data'])) {
                $rid = (int)($res['data']['id'] ?? 0);
                $flashSuccess = $t('Report #{id} creato.', ['id' => $rid]);
            } else {
                $flashError = $t('Errore creazione report: {error}', ['error' => (string)($res['error'] ?? $t('errore sconosciuto'))]);
                $activeModal = 'modal-new-report';
            }
        }
    } elseif ($reportAction === 'delete_report') {
        $reportId = (int)($_POST['report_id'] ?? 0);
        if ($reportId <= 0) {
            $flashError = $t('ID report non valido.');
        } else {
            $res = $api->request('DELETE', "reports/{$reportId}");
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Report eliminato.');
            } else {
                $flashError = $t('Errore eliminazione report: {error}', ['error' => (string)($res['error'] ?? $t('errore sconosciuto'))]);
            }
        }
    } elseif ($reportAction === 'save_schedule') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $scope = $parseScopeSelection((string)($_POST['scope'] ?? ''));
        $cadence = $parseCadence((string)($_POST['cadence'] ?? 'manual'));
        $cronExpr = trim((string)($_POST['cron_expr'] ?? ''));
        $channelRaw = trim((string)($_POST['channel_id'] ?? ''));
        $channelId = $channelRaw !== '' && ctype_digit($channelRaw) && (int)$channelRaw > 0 ? (int)$channelRaw : null;
        if ($name === '' || $scope === null || ($cadence === 'cron' && $cronExpr === '')) {
            $flashError = $t('Compila nome, perimetro e (per cron) espressione cron.');
            $activeModal = 'modal-schedule';
        } else {
            [$scopeType, $scopeId] = $scope;
            $body = [
                'name' => $name,
                'scope_type' => $scopeType,
                'scope_id' => $scopeId,
                'time_range' => $parseTimeRange((string)($_POST['time_range'] ?? '24h')),
                'format' => $parseFormat((string)($_POST['format'] ?? 'pdf')),
                'language' => $parseLanguage((string)($_POST['language'] ?? $currentLanguage)),
                'cadence' => $cadence,
                'cron_expr' => $cronExpr !== '' ? $cronExpr : null,
                'channel_id' => $channelId,
                'is_enabled' => isset($_POST['is_enabled']),
            ];
            if ($scheduleId > 0) {
                $res = $api->request('PATCH', "report-schedules/{$scheduleId}", $body);
                $okMessage = $t('Pianificazione aggiornata.');
                $errPrefix = $t('Errore aggiornamento pianificazione: {error}');
            } else {
                $res = $api->request('POST', 'report-schedules', $body);
                $okMessage = $t('Pianificazione creata.');
                $errPrefix = $t('Errore salvataggio pianificazione: {error}');
            }
            if (!empty($res['ok'])) {
                $flashSuccess = $okMessage;
            } else {
                $flashError = str_replace('{error}', (string)($res['error'] ?? $t('errore sconosciuto')), $errPrefix);
                $activeModal = 'modal-schedule';
            }
        }
    } elseif ($reportAction === 'delete_schedule') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        if ($scheduleId <= 0) {
            $flashError = $t('ID pianificazione non valido.');
        } else {
            $res = $api->request('DELETE', "report-schedules/{$scheduleId}");
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Pianificazione eliminata.');
            } else {
                $flashError = $t('Errore eliminazione pianificazione: {error}', ['error' => (string)($res['error'] ?? $t('errore sconosciuto'))]);
            }
        }
    } elseif ($reportAction === 'toggle_schedule') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        $targetEnabled = ((string)($_POST['target_enabled'] ?? '0')) === '1';
        if ($scheduleId > 0) {
            $res = $api->request('PATCH', "report-schedules/{$scheduleId}", ['is_enabled' => $targetEnabled]);
            if (!empty($res['ok'])) {
                $flashSuccess = $targetEnabled ? $t('Pianificazione attivata.') : $t('Pianificazione disattivata.');
            } else {
                $flashError = $t('Errore aggiornamento pianificazione: {error}', ['error' => (string)($res['error'] ?? $t('errore sconosciuto'))]);
            }
        }
    } elseif ($reportAction === 'run_schedule') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        if ($scheduleId > 0) {
            $res = $api->request('POST', "report-schedules/{$scheduleId}/run");
            if (!empty($res['ok']) && is_array($res['data'])) {
                $rid = (int)($res['data']['id'] ?? 0);
                $flashSuccess = $t('Report #{id} creato.', ['id' => $rid]);
            } else {
                $flashError = $t('Errore avvio pianificazione: {error}', ['error' => (string)($res['error'] ?? $t('errore sconosciuto'))]);
            }
        }
    }
}

$reportsRes = $api->request('GET', 'reports?limit=100');
$reports = (!empty($reportsRes['ok']) && is_array($reportsRes['data'])) ? $reportsRes['data'] : [];
$schedulesRes = $api->request('GET', 'report-schedules');
$schedules = (!empty($schedulesRes['ok']) && is_array($schedulesRes['data'])) ? $schedulesRes['data'] : [];
$sitesRes = $api->request('GET', 'sites');
$sites = (!empty($sitesRes['ok']) && is_array($sitesRes['data'])) ? $sitesRes['data'] : [];
$networksRes = $api->request('GET', 'networks');
$networks = (!empty($networksRes['ok']) && is_array($networksRes['data'])) ? $networksRes['data'] : [];
$channelsRes = $api->request('GET', 'notifications/channels');
$channels = (!empty($channelsRes['ok']) && is_array($channelsRes['data'])) ? $channelsRes['data'] : [];

$scopeLabels = ['global' => $t('Globale')];
foreach ($sites as $site) {
    $scopeLabels['site:' . (int)($site['id'] ?? 0)] = (string)($site['name'] ?? '');
}
foreach ($networks as $network) {
    $scopeLabels['network:' . (int)($network['id'] ?? 0)] = (string)($network['name'] ?? '');
}
$scopeLabel = static function (string $type, $id) use ($scopeLabels): string {
    if ($type === 'site' || $type === 'network') {
        $key = $type . ':' . (int)$id;
        return $scopeLabels[$key] ?? ($type . ' #' . (int)$id);
    }
    return $scopeLabels['global'];
};
$scopeValue = static function (string $type, $id): string {
    return in_array($type, ['site', 'network'], true) && $id !== null ? ($type . ':' . (int)$id) : '';
};
$formatDate = static function ($raw): string {
    $value = trim((string)($raw ?? ''));
    return $value !== '' ? str_replace('T', ' ', substr($value, 0, 19)) : '—';
};
$rangeLabels = ['15m' => '15m', '1h' => '1h', '24h' => '24h', '7d' => '7d', '30d' => '30d'];
$cadenceLabels = [
    'manual' => $t('Manuale'),
    'weekly' => $t('Settimanale'),
    'monthly' => $t('Mensile'),
    'cron' => 'Cron',
];
$statusLabels = [
    'queued' => $t('In coda'),
    'running' => $t('In esecuzione'),
    'completed' => $t('Completato'),
    'failed' => $t('Fallito'),
];
$statusClasses = [
    'queued' => '',
    'running' => '',
    'completed' => 'badge-up',
    'failed' => 'badge-down',
];
$renderScopeOptions = static function (string $selected) use ($sites, $networks, $scopeValue, $esc, $t): void {
    echo '<option value=""' . ($selected === '' ? ' selected' : '') . '>' . $esc($t('Globale')) . '</option>';
    if ($sites) {
        echo '<optgroup label="' . $esc($t('Siti')) . '">';
        foreach ($sites as $site) {
            $value = $scopeValue('site', (int)($site['id'] ?? 0));
            echo '<option value="' . $esc($value) . '"' . ($selected === $value ? ' selected' : '') . '>' . $esc((string)($site['name'] ?? '')) . '</option>';
        }
        echo '</optgroup>';
    }
    if ($networks) {
        echo '<optgroup label="' . $esc($t('Reti')) . '">';
        foreach ($networks as $network) {
            $value = $scopeValue('network', (int)($network['id'] ?? 0));
            echo '<option value="' . $esc($value) . '"' . ($selected === $value ? ' selected' : '') . '>' . $esc((string)($network['name'] ?? '') . ' (' . (string)($network['cidr'] ?? '') . ')') . '</option>';
        }
        echo '</optgroup>';
    }
};
?>
<div id="reportsPage" data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>">
  <div class="card">
    <div class="section-header-between">
      <div>
        <h2 style="margin:0;">Report Esecutivi</h2>
        <p class="muted" style="margin:4px 0 0;">Genera, consulta e scarica report esecutivi in HTML/PDF/JSON/CSV e gestisci le pianificazioni.</p>
      </div>
      <?php if ($canWriteReports): ?>
        <div class="toolbar-row" style="margin-bottom:0;">
          <button type="button" class="btn btn-primary" data-open-modal="modal-new-report">
            <i class="fa-solid fa-file-export" aria-hidden="true"></i> Nuovo Report
          </button>
          <button type="button" class="btn" data-open-modal="modal-schedule" data-new-schedule>
            <i class="fa-solid fa-calendar-plus" aria-hidden="true"></i> Nuova Pianificazione
          </button>
        </div>
      <?php endif; ?>
    </div>
  </div>

  <div class="card">
    <h2>Report Generati</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Data</th>
          <th>Perimetro</th>
          <th>Finestra</th>
          <th>Formato</th>
          <th>Stato</th>
          <th>Risk Score</th>
          <?php if ($canWriteReports): ?><th>Azioni</th><?php endif; ?>
        </tr>
      </thead>
      <tbody>
        <?php foreach ($reports as $report): ?>
          <?php
            $rid = (int)($report['id'] ?? 0);
            $rStatus = (string)($report['status'] ?? 'queued');
            $summary = is_array($report['summary'] ?? null) ? $report['summary'] : [];
            $kpi = is_array($summary['kpi'] ?? null) ? $summary['kpi'] : [];
            $scopeType = (string)($report['scope_type'] ?? 'global');
            $scopeId = $report['scope_id'] ?? null;
            $effectiveFormat = (string)($report['effective_format'] ?? $report['format'] ?? '');
            $pdfFallback = !empty($report['pdf_fallback']);
          ?>
          <tr data-report-status="<?= $esc($rStatus) ?>">
            <td><code>#<?= $rid ?></code></td>
            <td class="muted"><?= $esc($formatDate($report['created_at'] ?? null)) ?></td>
            <td><?= $esc($scopeLabel($scopeType, $scopeId)) ?></td>
            <td><?= $esc((string)($report['time_range'] ?? '')) ?></td>
            <td>
              <span class="badge"><?= $esc(strtoupper((string)($report['format'] ?? ''))) ?></span>
              <?php if ($pdfFallback): ?>
                <span class="badge badge-down" title="<?= $esc($t('Fallback HTML: libreria PDF non disponibile')) ?>"><?= $esc($t('Fallback HTML')) ?></span>
              <?php endif; ?>
            </td>
            <td>
              <span class="badge <?= $esc($statusClasses[$rStatus] ?? '') ?>"><?= $esc($statusLabels[$rStatus] ?? $rStatus) ?></span>
              <?php if (!empty($report['error_message'])): ?>
                <div class="muted"><?= $esc((string)$report['error_message']) ?></div>
              <?php endif; ?>
            </td>
            <td><?= isset($kpi['risk_score']) ? $esc(number_format((float)$kpi['risk_score'], 1)) . ' / 10' : '<span class="muted">—</span>' ?></td>
            <?php if ($canWriteReports): ?>
              <td>
                <div class="action-group">
                  <?php if (!empty($report['has_artifact']) && $rStatus === 'completed'): ?>
                    <a class="btn btn-sm btn-primary" href="report_download.php?id=<?= $rid ?>">
                      <i class="fa-solid fa-download" aria-hidden="true"></i> Download
                    </a>
                  <?php endif; ?>
                  <form method="post" class="inline-form" data-confirm="<?= $esc($t('Eliminare il report #{id}?', ['id' => $rid])) ?>">
                    <input type="hidden" name="report_action" value="delete_report">
                    <input type="hidden" name="report_id" value="<?= $rid ?>">
                    <button type="submit" class="btn btn-sm btn-danger" title="Elimina" aria-label="Elimina">
                      <i class="fa-solid fa-trash" aria-hidden="true"></i>
                    </button>
                  </form>
                </div>
              </td>
            <?php endif; ?>
          </tr>
        <?php endforeach; ?>
        <?php if (!$reports): ?>
          <tr><td colspan="<?= $canWriteReports ? 8 : 7 ?>" class="muted">Nessun report generato.</td></tr>
        <?php endif; ?>
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Pianificazioni Report</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Nome</th>
          <th>Perimetro</th>
          <th>Finestra</th>
          <th>Formato</th>
          <th>Cadenza</th>
          <th>Canale</th>
          <th>Prossima esecuzione</th>
          <th>Stato</th>
          <?php if ($canWriteReports): ?><th>Azioni</th><?php endif; ?>
        </tr>
      </thead>
      <tbody>
        <?php foreach ($schedules as $schedule): ?>
          <?php
            $sid = (int)($schedule['id'] ?? 0);
            $sEnabled = !empty($schedule['is_enabled']);
            $sScope = $scopeValue((string)($schedule['scope_type'] ?? 'global'), $schedule['scope_id'] ?? null);
          ?>
          <tr>
            <td><code>#<?= $sid ?></code></td>
            <td><strong><?= $esc((string)($schedule['name'] ?? '')) ?></strong></td>
            <td><?= $esc($scopeLabel((string)($schedule['scope_type'] ?? 'global'), $schedule['scope_id'] ?? null)) ?></td>
            <td><?= $esc((string)($schedule['time_range'] ?? '')) ?></td>
            <td><span class="badge"><?= $esc(strtoupper((string)($schedule['format'] ?? ''))) ?></span></td>
            <td>
              <?= $esc($cadenceLabels[$schedule['cadence'] ?? 'manual'] ?? (string)($schedule['cadence'] ?? '')) ?>
              <?php if (!empty($schedule['cron_expr'])): ?><br><code><?= $esc((string)$schedule['cron_expr']) ?></code><?php endif; ?>
            </td>
            <td><?= !empty($schedule['channel_name']) ? $esc((string)$schedule['channel_name']) : '<span class="muted">—</span>' ?></td>
            <td class="muted"><?= $esc($formatDate($schedule['next_run_at'] ?? null)) ?></td>
            <td><span class="badge <?= $sEnabled ? 'badge-up' : 'badge-down' ?>"><?= $sEnabled ? $esc($t('Attivo')) : $esc($t('Disattivato')) ?></span></td>
            <?php if ($canWriteReports): ?>
              <td>
                <div class="action-group">
                  <button type="button" class="btn btn-sm" data-open-modal="modal-schedule"
                          data-edit-schedule
                          data-schedule-id="<?= $sid ?>"
                          data-schedule-name="<?= $esc((string)($schedule['name'] ?? '')) ?>"
                          data-schedule-scope="<?= $esc($sScope) ?>"
                          data-schedule-range="<?= $esc((string)($schedule['time_range'] ?? '24h')) ?>"
                          data-schedule-format="<?= $esc((string)($schedule['format'] ?? 'pdf')) ?>"
                          data-schedule-language="<?= $esc((string)($schedule['language'] ?? 'en')) ?>"
                          data-schedule-cadence="<?= $esc((string)($schedule['cadence'] ?? 'manual')) ?>"
                          data-schedule-cron="<?= $esc((string)($schedule['cron_expr'] ?? '')) ?>"
                          data-schedule-channel="<?= (int)($schedule['channel_id'] ?? 0) ?>"
                          data-schedule-enabled="<?= $sEnabled ? '1' : '0' ?>"
                          title="Modifica" aria-label="Modifica">
                    <i class="fa-solid fa-pen" aria-hidden="true"></i>
                  </button>
                  <form method="post" class="inline-form">
                    <input type="hidden" name="report_action" value="run_schedule">
                    <input type="hidden" name="schedule_id" value="<?= $sid ?>">
                    <button type="submit" class="btn btn-sm" title="Esegui ora" aria-label="Esegui ora">
                      <i class="fa-solid fa-play" aria-hidden="true"></i>
                    </button>
                  </form>
                  <form method="post" class="inline-form">
                    <input type="hidden" name="report_action" value="toggle_schedule">
                    <input type="hidden" name="schedule_id" value="<?= $sid ?>">
                    <input type="hidden" name="target_enabled" value="<?= $sEnabled ? '0' : '1' ?>">
                    <button type="submit" class="btn btn-sm"><?= $sEnabled ? 'Disattiva' : 'Attiva' ?></button>
                  </form>
                  <form method="post" class="inline-form" data-confirm="<?= $esc($t('Eliminare la pianificazione "{name}"?', ['name' => (string)($schedule['name'] ?? '')])) ?>">
                    <input type="hidden" name="report_action" value="delete_schedule">
                    <input type="hidden" name="schedule_id" value="<?= $sid ?>">
                    <button type="submit" class="btn btn-sm btn-danger" title="Elimina" aria-label="Elimina">
                      <i class="fa-solid fa-trash" aria-hidden="true"></i>
                    </button>
                  </form>
                </div>
              </td>
            <?php endif; ?>
          </tr>
        <?php endforeach; ?>
        <?php if (!$schedules): ?>
          <tr><td colspan="<?= $canWriteReports ? 10 : 9 ?>" class="muted">Nessuna pianificazione configurata.</td></tr>
        <?php endif; ?>
      </tbody>
    </table>
  </div>

  <?php if ($canWriteReports): ?>
    <dialog id="modal-new-report" class="modal" aria-labelledby="modal-new-report-title">
      <div class="modal-header">
        <h3 id="modal-new-report-title">Nuovo Report</h3>
        <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
      </div>
      <form method="post" class="modal-body">
        <input type="hidden" name="report_action" value="create_report">
        <div class="grid-2">
          <label>Perimetro
            <select name="scope">
              <?php $renderScopeOptions($prefillScope); ?>
            </select>
          </label>
          <label>Finestra temporale
            <select name="time_range">
              <?php foreach ($rangeOptions as $rangeOption): ?>
                <option value="<?= $esc($rangeOption) ?>" <?= $rangeOption === $prefillRange ? 'selected' : '' ?>><?= $esc($rangeLabels[$rangeOption]) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>Formato
            <select name="format">
              <?php foreach ($formatOptions as $formatOption): ?>
                <option value="<?= $esc($formatOption) ?>" <?= $formatOption === $prefillFormat ? 'selected' : '' ?>><?= $esc(strtoupper($formatOption)) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>Lingua
            <select name="language">
              <?php foreach ($languageOptions as $langOption): ?>
                <option value="<?= $esc($langOption) ?>" <?= $langOption === $prefillLanguage ? 'selected' : '' ?>><?= $esc(strtoupper($langOption)) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
        </div>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal>Annulla</button>
          <button type="submit" class="btn btn-primary">Crea Report</button>
        </div>
      </form>
    </dialog>

    <dialog id="modal-schedule" class="modal" aria-labelledby="modal-schedule-title">
      <div class="modal-header">
        <h3 id="modal-schedule-title">Pianificazione Report</h3>
        <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
      </div>
      <form method="post" class="modal-body" id="reportScheduleForm"
            data-default-scope="<?= $esc($prefillScope) ?>"
            data-default-range="<?= $esc($prefillRange) ?>"
            data-default-format="<?= $esc($prefillFormat) ?>"
            data-default-language="<?= $esc($prefillLanguage) ?>">
        <input type="hidden" name="report_action" value="save_schedule">
        <input type="hidden" name="schedule_id" value="">
        <div class="grid-2">
          <label>Nome pianificazione
            <input type="text" name="name" required maxlength="150">
          </label>
          <label>Perimetro
            <select name="scope">
              <?php $renderScopeOptions($prefillScope); ?>
            </select>
          </label>
          <label>Finestra temporale
            <select name="time_range">
              <?php foreach ($rangeOptions as $rangeOption): ?>
                <option value="<?= $esc($rangeOption) ?>" <?= $rangeOption === $prefillRange ? 'selected' : '' ?>><?= $esc($rangeLabels[$rangeOption]) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>Formato
            <select name="format">
              <?php foreach ($formatOptions as $formatOption): ?>
                <option value="<?= $esc($formatOption) ?>" <?= $formatOption === $prefillFormat ? 'selected' : '' ?>><?= $esc(strtoupper($formatOption)) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>Lingua
            <select name="language">
              <?php foreach ($languageOptions as $langOption): ?>
                <option value="<?= $esc($langOption) ?>" <?= $langOption === $prefillLanguage ? 'selected' : '' ?>><?= $esc(strtoupper($langOption)) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>Cadenza
            <select name="cadence">
              <?php foreach ($cadenceOptions as $cadenceOption): ?>
                <option value="<?= $esc($cadenceOption) ?>"><?= $esc($cadenceLabels[$cadenceOption]) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>Espressione cron
            <input type="text" name="cron_expr" maxlength="100" placeholder="es. 0 2 * * 1">
          </label>
          <label>Canale di notifica (opzionale)
            <select name="channel_id">
              <option value="">— Nessun canale —</option>
              <?php foreach ($channels as $channel): ?>
                <option value="<?= (int)($channel['id'] ?? 0) ?>"><?= $esc((string)($channel['name'] ?? '')) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
        </div>
        <label class="checkbox-inline">
          <input type="checkbox" name="is_enabled" value="1" class="checkbox-auto" checked>
          <span>Abilitata</span>
        </label>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal>Annulla</button>
          <button type="submit" class="btn btn-primary">Salva Pianificazione</button>
        </div>
      </form>
    </dialog>
  <?php endif; ?>
</div>
<script src="/js/modals.js" defer></script>
<script src="/js/reports.js" defer></script>
