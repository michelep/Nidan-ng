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
?>
<div id="schedulesPage" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>">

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
<?php endif; ?>

<div class="card">
  <h2>Pianificazioni Attive</h2>
  <table>
    <thead>
      <tr><th>Profilo</th><th>Rete</th><th>Modalità / Tipo</th><th>Tempistica</th><th>Ultima / Prossima</th><th>Azione</th></tr>
    </thead>
    <tbody>
      <?php foreach ($schedules as $s): ?>
        <tr>
          <td><strong><?= htmlspecialchars((string)$s['name'], ENT_QUOTES, 'UTF-8') ?></strong></td>
          <td><?= htmlspecialchars((string)$s['network_name'], ENT_QUOTES, 'UTF-8') ?></td>
          <td><?= htmlspecialchars((string)$s['scan_mode'] . ' · ' . strtoupper((string)$s['scan_type']), ENT_QUOTES, 'UTF-8') ?></td>
          <td>
            <?= htmlspecialchars((string)$s['schedule_type'], ENT_QUOTES, 'UTF-8') ?>
            <?php if (!empty($s['interval_minutes'])): ?>(<?= (int)$s['interval_minutes'] ?>m)<?php endif; ?>
            <?php if (!empty($s['cron_expr'])): ?><code><?= htmlspecialchars((string)$s['cron_expr'], ENT_QUOTES, 'UTF-8') ?></code><?php endif; ?>
          </td>
          <td class="muted">
            Last: <?= htmlspecialchars((string)($s['last_run_at'] ?? '-'), ENT_QUOTES, 'UTF-8') ?><br>
            Next: <?= htmlspecialchars((string)($s['next_run_at'] ?? '-'), ENT_QUOTES, 'UTF-8') ?>
          </td>
          <td>
            <?php if ($canWriteSchedules): ?>
              <form method="post">
                <input type="hidden" name="action" value="run_schedule_now">
                <input type="hidden" name="schedule_id" value="<?= (int)$s['id'] ?>">
                <button type="submit" class="btn btn-sm btn-primary">Esegui ora</button>
              </form>
            <?php else: ?>
              <span class="muted">—</span>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

</div>
<script src="/js/modals.js" defer></script>
