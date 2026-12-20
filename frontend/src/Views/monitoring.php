<?php
/**
 * Vista di gestione del monitoring attivo dei servizi di Nidan-ng.
 *
 * Permette di configurare controlli ping/TCP/HTTP per un nodo, con intervallo,
 * soglia di fallimento e azione (webhook o canale di notifica).
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteMonitoring = !empty($perms['monitoring']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');

    if (!$canWriteMonitoring) {
        $flashError = 'Non hai i permessi di scrittura sul Monitoring.';
    } elseif ($action === 'create_monitor') {
        $hostId = (int)($_POST['host_id'] ?? 0);
        $monitorType = (string)($_POST['monitor_type'] ?? 'ping');
        $portRaw = trim((string)($_POST['port'] ?? ''));
        $path = trim((string)($_POST['path'] ?? ''));
        $actionType = (string)($_POST['action_type'] ?? 'none');
        $webhookId = (int)($_POST['action_webhook_id'] ?? 0);
        $notificationId = (int)($_POST['action_notification_id'] ?? 0);
        $agentIdRaw = trim((string)($_POST['agent_id'] ?? ''));
        $name = trim((string)($_POST['name'] ?? ''));

        if ($hostId <= 0) {
            $flashError = 'Seleziona un nodo da monitorare.';
            $activeModal = 'modal-new-monitor';
        } else {
            $body = [
                'host_id' => $hostId,
                'name' => $name !== '' ? $name : null,
                'monitor_type' => $monitorType,
                'port' => $portRaw !== '' ? (int)$portRaw : null,
                'path' => $path !== '' ? $path : null,
                'use_tls' => isset($_POST['use_tls']),
                'check_interval_seconds' => max(5, (int)($_POST['check_interval_seconds'] ?? 60)),
                'timeout_seconds' => (float)($_POST['timeout_seconds'] ?? 5.0),
                'failure_threshold' => max(1, (int)($_POST['failure_threshold'] ?? 3)),
                'action_type' => $actionType,
                'action_webhook_id' => ($actionType === 'webhook' && $webhookId > 0) ? $webhookId : null,
                'action_notification_id' => ($actionType === 'notification' && $notificationId > 0) ? $notificationId : null,
                'agent_id' => $agentIdRaw !== '' ? (int)$agentIdRaw : null,
                'is_enabled' => isset($_POST['is_enabled']),
            ];
            $res = $api->request('POST', 'monitoring', $body);
            if (!empty($res['ok'])) {
                $flashSuccess = 'Monitor creato.';
            } else {
                $flashError = 'Errore creazione monitor: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-monitor';
            }
        }
    } elseif ($action === 'toggle_monitor') {
        $monitorId = (int)($_POST['monitor_id'] ?? 0);
        $targetEnabled = ((string)($_POST['target_enabled'] ?? '0')) === '1';
        if ($monitorId > 0) {
            $res = $api->request('PATCH', "monitoring/{$monitorId}", ['is_enabled' => $targetEnabled]);
            if (!empty($res['ok'])) {
                $flashSuccess = $targetEnabled ? 'Monitor attivato.' : 'Monitor disattivato.';
            } else {
                $flashError = 'Errore aggiornamento monitor: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($action === 'delete_monitor') {
        $monitorId = (int)($_POST['monitor_id'] ?? 0);
        if ($monitorId > 0) {
            $res = $api->request('DELETE', "monitoring/{$monitorId}");
            if (!empty($res['ok'])) {
                $flashSuccess = 'Monitor eliminato.';
            } else {
                $flashError = 'Errore eliminazione monitor: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    }
}

$monitorsRes = $api->request('GET', 'monitoring');
$monitors = (!empty($monitorsRes['ok']) && is_array($monitorsRes['data'])) ? $monitorsRes['data'] : [];

$hostsRes = $api->request('GET', 'hosts');
$hosts = (!empty($hostsRes['ok']) && is_array($hostsRes['data'])) ? $hostsRes['data'] : [];

$webhooksRes = $api->request('GET', 'webhooks');
$webhooks = (!empty($webhooksRes['ok']) && is_array($webhooksRes['data'])) ? $webhooksRes['data'] : [];

$channelsRes = $api->request('GET', 'notifications/channels');
$channels = (!empty($channelsRes['ok']) && is_array($channelsRes['data'])) ? $channelsRes['data'] : [];

$agentsRes = $api->request('GET', 'agents');
$agents = (!empty($agentsRes['ok']) && is_array($agentsRes['data'])) ? $agentsRes['data'] : [];

$statusLabels = ['up' => 'UP', 'down' => 'DOWN', 'unknown' => 'Sconosciuto'];
?>
<div id="monitoringPage" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>">

<?php if ($canWriteMonitoring): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-monitor">Nuovo Monitor</button>
</div>

<dialog id="modal-new-monitor" class="modal" aria-labelledby="modal-new-monitor-title">
  <div class="modal-header">
    <h3 id="modal-new-monitor-title">Nuovo Monitor Attivo</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="action" value="create_monitor">
    <div class="grid-2">
      <label>Nodo da monitorare
        <select name="host_id" required>
          <option value="">— Seleziona —</option>
          <?php foreach ($hosts as $h): ?>
            <option value="<?= (int)($h['id'] ?? 0) ?>">
              <?= htmlspecialchars((string)($h['ip_address'] ?? '') . (!empty($h['hostname']) ? ' (' . $h['hostname'] . ')' : ''), ENT_QUOTES, 'UTF-8') ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label>Nome (opzionale)
        <input type="text" name="name" maxlength="150" placeholder="es. HTTP health web01">
      </label>
      <label>Tipo controllo
        <select name="monitor_type" id="monitorTypeSelect">
          <option value="ping">Ping (ICMP)</option>
          <option value="tcp">Connessione TCP</option>
          <option value="http">Connessione HTTP</option>
        </select>
      </label>
      <label data-show-for-type="tcp,http">Porta
        <input type="number" name="port" min="1" max="65535" placeholder="es. 443">
      </label>
      <label data-show-for-type="http">Percorso HTTP
        <input type="text" name="path" placeholder="/">
      </label>
      <label class="checkbox-inline" data-show-for-type="http">
        <input type="checkbox" name="use_tls" value="1" class="checkbox-auto">
        <span>Usa HTTPS/TLS</span>
      </label>
      <label>Esecuzione
        <select name="agent_id">
          <option value="">Locale (backend)</option>
          <?php foreach ($agents as $ag): ?>
            <option value="<?= (int)($ag['id'] ?? 0) ?>"><?= htmlspecialchars((string)($ag['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></option>
          <?php endforeach; ?>
        </select>
      </label>
      <label>Intervallo controllo (secondi)
        <input type="number" name="check_interval_seconds" min="5" max="86400" value="60">
      </label>
      <label>Timeout (secondi)
        <input type="number" step="0.5" name="timeout_seconds" min="0.5" max="60" value="5">
      </label>
      <label>Soglia di fallimento (numero controlli falliti consecutivi)
        <input type="number" name="failure_threshold" min="1" max="100" value="3">
      </label>
      <label>Azione al superamento soglia
        <select name="action_type" id="actionTypeSelect">
          <option value="none">Nessuna</option>
          <option value="webhook">Webhook</option>
          <option value="notification">Notifica</option>
        </select>
      </label>
      <label data-show-for-action="webhook">Webhook
        <select name="action_webhook_id">
          <option value="">— Seleziona —</option>
          <?php foreach ($webhooks as $wh): ?>
            <option value="<?= (int)($wh['id'] ?? 0) ?>"><?= htmlspecialchars((string)($wh['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></option>
          <?php endforeach; ?>
        </select>
      </label>
      <label data-show-for-action="notification">Canale di notifica
        <select name="action_notification_id">
          <option value="">— Seleziona —</option>
          <?php foreach ($channels as $ch): ?>
            <option value="<?= (int)($ch['id'] ?? 0) ?>">
              <?= htmlspecialchars((string)($ch['name'] ?? '') . ' (' . (string)($ch['channel_type'] ?? '') . ')', ENT_QUOTES, 'UTF-8') ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label class="checkbox-inline">
        <input type="checkbox" name="is_enabled" value="1" checked class="checkbox-auto">
        <span>Abilitato</span>
      </label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Crea Monitor</button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2>Monitoring Attivo</h2>
  <p class="muted">Controlli periodici ping, TCP o HTTP con soglia di fallimento e azione automatica.</p>
  <table>
    <thead>
      <tr>
        <th>Host</th>
        <th>Controllo</th>
        <th>Stato</th>
        <th>Fallimenti</th>
        <th>Ultimo check</th>
        <th>Azione</th>
        <th>Esecutore</th>
        <?php if ($canWriteMonitoring): ?><th>Azioni</th><?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($monitors as $mon): ?>
        <?php
          $monId = (int)($mon['id'] ?? 0);
          $monType = (string)($mon['monitor_type'] ?? '');
          $lastStatus = (string)($mon['last_status'] ?? 'unknown');
          $lastCheckedRaw = (string)($mon['last_checked_at'] ?? '');
          $lastChecked = $lastCheckedRaw !== '' ? str_replace('T', ' ', substr($lastCheckedRaw, 0, 19)) : '-';
          $isEnabled = !empty($mon['is_enabled']);
          $actionType = (string)($mon['action_type'] ?? 'none');
          if ($actionType === 'webhook') {
              $actionText = 'Webhook: ' . (string)($mon['action_webhook_name'] ?? '-');
          } elseif ($actionType === 'notification') {
              $actionText = 'Notifica: ' . (string)($mon['action_notification_name'] ?? '-');
          } else {
              $actionText = '—';
          }
        ?>
        <tr>
          <td>
            <a href="?page=host_detail&amp;id=<?= (int)($mon['host_id'] ?? 0) ?>"><code><?= htmlspecialchars((string)($mon['ip_address'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></a>
            <?php if (!empty($mon['hostname'])): ?><br><span class="muted"><?= htmlspecialchars((string)$mon['hostname'], ENT_QUOTES, 'UTF-8') ?></span><?php endif; ?>
          </td>
          <td>
            <code><?= htmlspecialchars(strtoupper($monType), ENT_QUOTES, 'UTF-8') ?></code>
            <?php if (!empty($mon['port'])): ?>:<?= (int)$mon['port'] ?><?php endif; ?>
            <?php if ($monType === 'http' && !empty($mon['path'])): ?><div class="muted"><?= htmlspecialchars((string)$mon['path'], ENT_QUOTES, 'UTF-8') ?><?= !empty($mon['use_tls']) ? ' (TLS)' : '' ?></div><?php endif; ?>
            <?php if (!empty($mon['name'])): ?><div class="muted"><?= htmlspecialchars((string)$mon['name'], ENT_QUOTES, 'UTF-8') ?></div><?php endif; ?>
          </td>
          <td>
            <span class="badge <?= $lastStatus === 'up' ? 'badge-up' : ($lastStatus === 'down' ? 'badge-down' : '') ?>">
              <?= htmlspecialchars($statusLabels[$lastStatus] ?? $lastStatus, ENT_QUOTES, 'UTF-8') ?>
            </span>
            <?php if (!$isEnabled): ?><div class="muted">Disattivato</div><?php endif; ?>
          </td>
          <td><?= (int)($mon['consecutive_failures'] ?? 0) ?> / <?= (int)($mon['failure_threshold'] ?? 1) ?></td>
          <td class="muted">
            <?= htmlspecialchars($lastChecked, ENT_QUOTES, 'UTF-8') ?>
            <?php if (!empty($mon['last_error'])): ?><div class="muted"><?= htmlspecialchars((string)$mon['last_error'], ENT_QUOTES, 'UTF-8') ?></div><?php endif; ?>
          </td>
          <td class="muted"><?= htmlspecialchars($actionText, ENT_QUOTES, 'UTF-8') ?></td>
          <td><?= htmlspecialchars((string)($mon['agent_name'] ?? 'Locale'), ENT_QUOTES, 'UTF-8') ?></td>
          <?php if ($canWriteMonitoring): ?>
            <td>
              <div class="action-group">
                <form method="post" class="inline-form">
                  <input type="hidden" name="action" value="toggle_monitor">
                  <input type="hidden" name="monitor_id" value="<?= $monId ?>">
                  <input type="hidden" name="target_enabled" value="<?= $isEnabled ? '0' : '1' ?>">
                  <button type="submit" class="btn btn-sm"><?= $isEnabled ? 'Disattiva' : 'Attiva' ?></button>
                </form>
                <form method="post" class="inline-form">
                  <input type="hidden" name="action" value="delete_monitor">
                  <input type="hidden" name="monitor_id" value="<?= $monId ?>">
                  <button type="submit" class="btn btn-sm btn-danger">Elimina</button>
                </form>
              </div>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      <?php if (!$monitors): ?>
        <tr><td colspan="<?= $canWriteMonitoring ? 8 : 7 ?>" class="muted">Nessun monitor configurato.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

</div>
<script src="/js/modals.js" defer></script>
<script src="/js/monitoring.js" defer></script>
