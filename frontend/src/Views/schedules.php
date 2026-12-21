<?php
// src/Views/schedules.php
declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteSchedules = !empty($perms['schedules']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;
$editSchedule = null;
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');

    if (!$canWriteSchedules) {
        $flashError = 'Non hai i permessi di scrittura sulle Pianificazioni.';
    } elseif ($action === 'create_schedule') {
        $networkId = (int)($_POST['network_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $scheduleType = (string)($_POST['schedule_type'] ?? 'interval');
        $intervalMinutesRaw = trim((string)($_POST['interval_minutes'] ?? ''));
        $cronExpr = trim((string)($_POST['cron_expr'] ?? ''));

        if ($networkId <= 0 || $name === '') {
            $flashError = 'Seleziona una rete e specifica un nome per la pianificazione.';
            $activeModal = 'modal-new-schedule';
        } else {
            $body = [
                'network_id' => $networkId,
                'name' => $name,
                'scan_type' => (string)($_POST['scan_type'] ?? 'both'),
                'scan_mode' => (string)($_POST['scan_mode'] ?? 'standard'),
                'tcp_ports_spec' => trim((string)($_POST['tcp_ports_spec'] ?? '')),
                'udp_ports_spec' => trim((string)($_POST['udp_ports_spec'] ?? '')),
                'timeout_seconds' => (float)($_POST['timeout_seconds'] ?? 1.0),
                'schedule_type' => $scheduleType,
                'interval_minutes' => ($scheduleType === 'interval' && $intervalMinutesRaw !== '') ? (int)$intervalMinutesRaw : null,
                'cron_expr' => ($scheduleType === 'cron' && $cronExpr !== '') ? $cronExpr : null,
                'is_enabled' => true,
            ];

            $res = $api->request('POST', 'schedules', $body);
            if (!empty($res['ok'])) {
                $flashSuccess = "Pianificazione '{$name}' creata.";
            } else {
                $flashError = 'Errore creazione pianificazione: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-schedule';
            }
        }
    } elseif ($action === 'update_schedule') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        $networkId = (int)($_POST['network_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $scanType = (string)($_POST['scan_type'] ?? 'both');
        $scanMode = (string)($_POST['scan_mode'] ?? 'standard');
        $tcpPorts = trim((string)($_POST['tcp_ports_spec'] ?? ''));
        $udpPorts = trim((string)($_POST['udp_ports_spec'] ?? ''));
        $timeoutRaw = trim((string)($_POST['timeout_seconds'] ?? '1.0'));
        $timeout = $timeoutRaw !== '' ? (float)$timeoutRaw : 1.0;
        $concurrency = (int)($_POST['concurrency'] ?? 50);
        if ($concurrency <= 0) {
            $concurrency = 50;
        }
        $scheduleType = (string)($_POST['schedule_type'] ?? 'interval');
        $intervalRaw = trim((string)($_POST['interval_minutes'] ?? ''));
        $cronExpr = trim((string)($_POST['cron_expr'] ?? ''));
        $intervalMinutes = ($scheduleType === 'interval' && $intervalRaw !== '' && ctype_digit($intervalRaw))
            ? (int)$intervalRaw
            : null;
        $editSchedule = [
            'id' => $scheduleId,
            'network_id' => $networkId,
            'name' => $name,
            'scan_type' => $scanType,
            'scan_mode' => $scanMode,
            'tcp_ports_spec' => $tcpPorts,
            'udp_ports_spec' => $udpPorts,
            'timeout_seconds' => $timeout,
            'concurrency' => $concurrency,
            'schedule_type' => $scheduleType,
            'interval_minutes' => $intervalMinutes,
            'cron_expr' => $cronExpr,
        ];
        if ($scheduleId <= 0 || $networkId <= 0 || $name === '') {
            $flashError = $t('Seleziona una rete e specifica un nome per la pianificazione.');
            $activeModal = 'modal-edit-schedule';
        } else {
            $res = $api->request('PATCH', "schedules/{$scheduleId}", [
                'network_id' => $networkId,
                'name' => $name,
                'scan_type' => $scanType,
                'scan_mode' => $scanMode,
                'tcp_ports_spec' => $tcpPorts,
                'udp_ports_spec' => $udpPorts,
                'timeout_seconds' => $timeout,
                'concurrency' => $concurrency,
                'schedule_type' => $scheduleType,
                'interval_minutes' => $scheduleType === 'interval' ? $intervalMinutes : null,
                'cron_expr' => $scheduleType === 'cron' && $cronExpr !== '' ? $cronExpr : null,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = $t("Pianificazione '{name}' aggiornata.", ['name' => $name]);
            } else {
                $flashError = $t('Errore aggiornamento pianificazione: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
                $activeModal = 'modal-edit-schedule';
            }
        }
    } elseif ($action === 'delete_schedule') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        if ($scheduleId <= 0) {
            $flashError = $t('ID pianificazione non valido.');
        } else {
            $res = $api->request('DELETE', "schedules/{$scheduleId}");
            if (!empty($res['ok'])) {
                $deletedName = (string)($res['data']['name'] ?? ($_POST['schedule_name'] ?? ''));
                $flashSuccess = $t("Pianificazione '{name}' eliminata.", ['name' => $deletedName]);
            } else {
                $flashError = $t('Errore eliminazione pianificazione: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($action === 'run_schedule_now') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        if ($scheduleId <= 0) {
            $flashError = 'ID pianificazione non valido.';
        } else {
            $res = $api->request('POST', "schedules/{$scheduleId}/run-now");
            if (!empty($res['ok'])) {
                $flashSuccess = "Pianificazione #{$scheduleId} avviata.";
            } else {
                $flashError = 'Errore avvio pianificazione: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    }
}

$netsRes = $api->request('GET', 'networks');
$networks = ($netsRes['ok'] && is_array($netsRes['data'])) ? $netsRes['data'] : [];

$schedRes = $api->request('GET', 'schedules');
$schedules = ($schedRes['ok'] && is_array($schedRes['data'])) ? $schedRes['data'] : [];

$defaultNetworkId = (int)($networks[0]['id'] ?? 0);
$editId = (int)($editSchedule['id'] ?? 0);
$editNetworkId = (int)($editSchedule['network_id'] ?? $defaultNetworkId);
$editName = (string)($editSchedule['name'] ?? '');
$editScanType = (string)($editSchedule['scan_type'] ?? 'both');
$editScanMode = (string)($editSchedule['scan_mode'] ?? 'standard');
$editTcpPorts = (string)($editSchedule['tcp_ports_spec'] ?? '22,80,443,3306,5432,8080');
$editUdpPorts = (string)($editSchedule['udp_ports_spec'] ?? '53,123,161');
$editTimeout = (string)($editSchedule['timeout_seconds'] ?? '1.0');
$editConcurrency = (int)($editSchedule['concurrency'] ?? 50);
$editScheduleType = (string)($editSchedule['schedule_type'] ?? 'interval');
$editInterval = isset($editSchedule['interval_minutes']) && $editSchedule['interval_minutes'] !== null
    ? (string)(int)$editSchedule['interval_minutes']
    : '60';
$editCron = (string)($editSchedule['cron_expr'] ?? '');

$formatScheduleTs = static function ($raw): string {
    $value = trim((string)($raw ?? ''));
    if ($value === '') {
        return '-';
    }
    $value = str_replace('T', ' ', $value);
    return substr($value, 0, 19);
};
?>
<div id="schedulesPage" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>"
     data-label-active="<?= $esc($t('Attivo')) ?>"
     data-label-paused="<?= $esc($t('In pausa')) ?>"
     data-label-pause="<?= $esc($t('Metti in pausa')) ?>"
     data-label-enable="<?= $esc($t('Attiva')) ?>"
     data-label-network-error="<?= $esc($t('Errore di comunicazione con il server.')) ?>">

<?php if ($canWriteSchedules): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-schedule">Nuova Pianificazione &amp; Modalità</button>
</div>

<dialog id="modal-new-schedule" class="modal" aria-labelledby="modal-new-schedule-title">
  <div class="modal-header">
    <h3 id="modal-new-schedule-title">Nuova Pianificazione &amp; Modalità</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="action" value="create_schedule">
    <div class="grid-2">
      <label>Rete Target
        <select name="network_id" required>
          <?php foreach ($networks as $n): ?>
            <option value="<?= (int)$n['id'] ?>"><?= htmlspecialchars((string)$n['name'] . ' (' . $n['cidr'] . ')', ENT_QUOTES, 'UTF-8') ?></option>
          <?php endforeach; ?>
        </select>
      </label>
      <label>Nome Profilo <input type="text" name="name" placeholder="Audit Standard Orario" required></label>
      <label>Protocolli
        <select name="scan_type">
          <option value="both">TCP + UDP</option>
          <option value="tcp">Solo TCP</option>
          <option value="udp">Solo UDP</option>
        </select>
      </label>
      <label>Modalità
        <select name="scan_mode">
          <option value="quick">Quick</option>
          <option value="standard" selected>Standard</option>
          <option value="deep">Deep</option>
          <option value="banner_only">Banner Only</option>
        </select>
      </label>
      <label>Porte TCP <input type="text" name="tcp_ports_spec" value="22,80,443,3306,5432,8080"></label>
      <label>Porte UDP <input type="text" name="udp_ports_spec" value="53,123,161"></label>
      <label>Timeout (sec) <input type="number" step="0.1" name="timeout_seconds" value="1.0"></label>
      <label>Tipo Tempistica
        <select name="schedule_type">
          <option value="interval">Intervallo (minuti)</option>
          <option value="cron">Espressione Cron</option>
          <option value="manual">Manuale</option>
        </select>
      </label>
      <label>Intervallo (minuti) <input type="number" name="interval_minutes" value="60"></label>
      <label>Espressione Cron (opzionale) <input type="text" name="cron_expr" placeholder="0 2 * * *"></label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Crea Pianificazione</button>
    </div>
  </form>
</dialog>

<dialog id="modal-edit-schedule" class="modal" aria-labelledby="modal-edit-schedule-title">
  <div class="modal-header">
    <h3 id="modal-edit-schedule-title"><?= $esc($t('Modifica Pianificazione')) ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
  </div>
  <form method="post" class="modal-body" id="editScheduleForm">
    <input type="hidden" name="action" value="update_schedule">
    <input type="hidden" name="schedule_id" value="<?= $editId ?>">
    <div class="grid-2">
      <label><?= $esc($t('Rete Target')) ?>
        <select name="network_id" required>
          <?php foreach ($networks as $n): ?>
            <?php $netId = (int)($n['id'] ?? 0); ?>
            <option value="<?= $netId ?>" <?= $editNetworkId === $netId ? 'selected' : '' ?>>
              <?= $esc((string)($n['name'] ?? '') . ' (' . (string)($n['cidr'] ?? '') . ')') ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label><?= $esc($t('Nome Profilo')) ?>
        <input type="text" name="name" value="<?= $esc($editName) ?>" placeholder="Audit Standard Orario" required>
      </label>
      <label><?= $esc($t('Protocolli')) ?>
        <select name="scan_type">
          <?php foreach (['both' => 'TCP + UDP', 'tcp' => $t('Solo TCP'), 'udp' => $t('Solo UDP')] as $typeValue => $typeLabel): ?>
            <option value="<?= $esc($typeValue) ?>" <?= $editScanType === $typeValue ? 'selected' : '' ?>><?= $esc($typeLabel) ?></option>
          <?php endforeach; ?>
        </select>
      </label>
      <label><?= $esc($t('Modalità')) ?>
        <select name="scan_mode">
          <?php foreach (['quick' => 'Quick', 'standard' => 'Standard', 'deep' => 'Deep', 'banner_only' => 'Banner Only'] as $modeValue => $modeLabel): ?>
            <option value="<?= $esc($modeValue) ?>" <?= $editScanMode === $modeValue ? 'selected' : '' ?>><?= $esc($modeLabel) ?></option>
          <?php endforeach; ?>
        </select>
      </label>
      <label><?= $esc($t('Porte TCP')) ?>
        <input type="text" name="tcp_ports_spec" value="<?= $esc($editTcpPorts) ?>">
      </label>
      <label><?= $esc($t('Porte UDP')) ?>
        <input type="text" name="udp_ports_spec" value="<?= $esc($editUdpPorts) ?>">
      </label>
      <label><?= $esc($t('Timeout (sec)')) ?>
        <input type="number" step="0.1" min="0.1" max="30" name="timeout_seconds" value="<?= $esc($editTimeout) ?>">
      </label>
      <label><?= $esc($t('Concorrenza')) ?>
        <input type="number" min="1" max="500" name="concurrency" value="<?= $editConcurrency ?>">
      </label>
      <label><?= $esc($t('Tipo Tempistica')) ?>
        <select name="schedule_type">
          <?php foreach (['interval' => $t('Intervallo (minuti)'), 'cron' => $t('Espressione Cron'), 'manual' => $t('Manuale')] as $schedTypeValue => $schedTypeLabel): ?>
            <option value="<?= $esc($schedTypeValue) ?>" <?= $editScheduleType === $schedTypeValue ? 'selected' : '' ?>><?= $esc($schedTypeLabel) ?></option>
          <?php endforeach; ?>
        </select>
      </label>
      <label><?= $esc($t('Intervallo (minuti)')) ?>
        <input type="number" min="1" max="10080" name="interval_minutes" value="<?= $esc($editInterval) ?>">
      </label>
      <label><?= $esc($t('Espressione Cron (opzionale)')) ?>
        <input type="text" name="cron_expr" value="<?= $esc($editCron) ?>" placeholder="0 2 * * *">
      </label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
      <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Modifiche')) ?></button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2>Pianificazioni</h2>
  <div id="scheduleAjaxFeedback" class="alert" role="status" hidden></div>
  <table>
    <thead>
      <tr><th>Profilo</th><th>Rete</th><th>Modalità / Tipo</th><th>Tempistica</th><th>Stato</th><th>Ultima / Prossima</th><th>Azioni</th></tr>
    </thead>
    <tbody>
      <?php foreach ($schedules as $s): ?>
        <?php
          $sid = (int)($s['id'] ?? 0);
          $sEnabled = !empty($s['is_enabled']);
          $sTimeout = (string)($s['timeout_seconds'] ?? '1.0');
        ?>
        <tr data-schedule-row="<?= $sid ?>">
          <td><strong><?= $esc((string)($s['name'] ?? '')) ?></strong></td>
          <td><?= $esc((string)($s['network_name'] ?? '')) ?></td>
          <td><?= $esc((string)($s['scan_mode'] ?? '') . ' · ' . strtoupper((string)($s['scan_type'] ?? ''))) ?></td>
          <td>
            <?= $esc((string)($s['schedule_type'] ?? '')) ?>
            <?php if (!empty($s['interval_minutes'])): ?>(<?= (int)$s['interval_minutes'] ?>m)<?php endif; ?>
            <?php if (!empty($s['cron_expr'])): ?><code><?= $esc((string)$s['cron_expr']) ?></code><?php endif; ?>
          </td>
          <td>
            <span class="badge <?= $sEnabled ? 'badge-up' : 'badge-down' ?>" data-schedule-status>
              <?= $esc($sEnabled ? $t('Attivo') : $t('In pausa')) ?>
            </span>
          </td>
          <td class="muted">
            Last: <span data-schedule-last><?= $esc($formatScheduleTs($s['last_run_at'] ?? null)) ?></span><br>
            Next: <span data-schedule-next><?= $esc($formatScheduleTs($s['next_run_at'] ?? null)) ?></span>
          </td>
          <td>
            <?php if ($canWriteSchedules): ?>
              <div class="action-group">
                <button type="button" class="btn btn-sm"
                        data-open-modal="modal-edit-schedule"
                        data-edit-schedule
                        data-schedule-id="<?= $sid ?>"
                        data-schedule-network-id="<?= (int)($s['network_id'] ?? 0) ?>"
                        data-schedule-name="<?= $esc((string)($s['name'] ?? '')) ?>"
                        data-schedule-scan-type="<?= $esc((string)($s['scan_type'] ?? 'both')) ?>"
                        data-schedule-scan-mode="<?= $esc((string)($s['scan_mode'] ?? 'standard')) ?>"
                        data-schedule-tcp-ports="<?= $esc((string)($s['tcp_ports_spec'] ?? '')) ?>"
                        data-schedule-udp-ports="<?= $esc((string)($s['udp_ports_spec'] ?? '')) ?>"
                        data-schedule-timeout="<?= $esc($sTimeout) ?>"
                        data-schedule-concurrency="<?= (int)($s['concurrency'] ?? 50) ?>"
                        data-schedule-type="<?= $esc((string)($s['schedule_type'] ?? 'interval')) ?>"
                        data-schedule-interval="<?= isset($s['interval_minutes']) && $s['interval_minutes'] !== null ? (int)$s['interval_minutes'] : '' ?>"
                        data-schedule-cron="<?= $esc((string)($s['cron_expr'] ?? '')) ?>"
                        title="<?= $esc($t('Modifica')) ?>" aria-label="<?= $esc($t('Modifica')) ?>">
                  <i class="fa-solid fa-pen" aria-hidden="true"></i>
                </button>
                <button type="button" class="btn btn-sm"
                        data-schedule-toggle
                        data-schedule-id="<?= $sid ?>"
                        data-schedule-enabled="<?= $sEnabled ? '1' : '0' ?>"
                        title="<?= $esc($sEnabled ? $t('Metti in pausa') : $t('Attiva')) ?>"
                        aria-label="<?= $esc($sEnabled ? $t('Metti in pausa') : $t('Attiva')) ?>">
                  <i class="fa-solid <?= $sEnabled ? 'fa-pause' : 'fa-play' ?>" aria-hidden="true"></i>
                  <span><?= $esc($sEnabled ? $t('Metti in pausa') : $t('Attiva')) ?></span>
                </button>
                <form method="post" class="inline-form">
                  <input type="hidden" name="action" value="run_schedule_now">
                  <input type="hidden" name="schedule_id" value="<?= $sid ?>">
                  <button type="submit" class="btn btn-sm btn-primary"><?= $esc($t('Esegui ora')) ?></button>
                </form>
                <form method="post" class="inline-form"
                      data-confirm="<?= $esc($t('Eliminare la pianificazione "{name}"?', ['name' => (string)($s['name'] ?? '')])) ?>">
                  <input type="hidden" name="action" value="delete_schedule">
                  <input type="hidden" name="schedule_id" value="<?= $sid ?>">
                  <input type="hidden" name="schedule_name" value="<?= $esc((string)($s['name'] ?? '')) ?>">
                  <button type="submit" class="btn btn-sm btn-danger"
                          title="<?= $esc($t('Elimina')) ?>" aria-label="<?= $esc($t('Elimina')) ?>">
                    <i class="fa-solid fa-trash" aria-hidden="true"></i>
                  </button>
                </form>
              </div>
            <?php else: ?>
              <span class="muted">—</span>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$schedules): ?>
        <tr><td colspan="7" class="muted">Nessuna pianificazione presente.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

</div>
<script src="/js/modals.js" defer></script>
<script src="/js/schedules.js" defer></script>
