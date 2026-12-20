<?php
/**
 * Vista di gestione agenti di scansione distribuiti per Nidan-ng.
 *
 * Cosa fa questo codice:
 * - Permette di registrare un nuovo agente associandolo a un segmento di rete e mostra il token una tantum.
 * - Consente di modificare nome, zona, segmento di rete e stato attivo, o reimpostare la chiave dell'agente.
 * - Espone telemetria base (stato, abilitazione, IP e ultimo heartbeat) rispetto ai permessi ACL su `agents`.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteAgents = !empty($perms['agents']['write']) || !empty($myAcl['is_admin']);
$issuedTokenInfo = null;
$activeModal = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $formAction = (string)($_POST['agent_action'] ?? '');

    if (!$canWriteAgents) {
        $flashError = 'Non hai i permessi di scrittura sulla funzionalità Agenti.';
    } elseif ($formAction === 'create') {
        $name = trim((string)($_POST['name'] ?? ''));
        $zoneLabel = trim((string)($_POST['zone_label'] ?? ''));
        $networkIdRaw = trim((string)($_POST['network_id'] ?? ''));

        if ($name === '') {
            $flashError = "Il nome dell'agente è obbligatorio.";
            $activeModal = 'modal-new-agent';
        } else {
            $body = [
                'name' => $name,
                'zone_label' => $zoneLabel !== '' ? $zoneLabel : null,
                'network_id' => $networkIdRaw !== '' ? (int)$networkIdRaw : null,
            ];
            $res = $api->request('POST', 'agents', $body);
            if (!empty($res['ok']) && is_array($res['data'])) {
                $issuedTokenInfo = $res['data'];
                $flashSuccess = 'Agente "' . $name . '" registrato. Copia ora il token generato.';
            } else {
                $flashError = 'Errore registrazione agente: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-agent';
            }
        }
    } elseif ($formAction === 'update') {
        $agentId = (int)($_POST['agent_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $zoneLabel = trim((string)($_POST['zone_label'] ?? ''));
        $networkIdRaw = trim((string)($_POST['network_id'] ?? ''));
        $isActive = isset($_POST['is_active']);

        if ($agentId <= 0 || $name === '') {
            $flashError = 'ID agente o nome non valido.';
        } else {
            $body = [
                'name' => $name,
                'zone_label' => $zoneLabel,
                'network_id' => $networkIdRaw !== '' ? (int)$networkIdRaw : null,
                'is_active' => $isActive,
            ];
            $res = $api->request('PATCH', "agents/{$agentId}", $body);
            if (!empty($res['ok'])) {
                $flashSuccess = "Configurazione agente #{$agentId} aggiornata.";
            } else {
                $flashError = 'Errore aggiornamento agente: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($formAction === 'reset_token') {
        $agentId = (int)($_POST['agent_id'] ?? 0);
        if ($agentId <= 0) {
            $flashError = 'ID agente non valido.';
        } else {
            $res = $api->request('POST', "agents/{$agentId}/reset-token");
            if (!empty($res['ok']) && is_array($res['data'])) {
                $issuedTokenInfo = $res['data'];
                $flashSuccess = 'Token agente rigenerato. Copia ora il nuovo token.';
            } else {
                $flashError = 'Errore rigenerazione token: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($formAction === 'toggle_active') {
        $agentId = (int)($_POST['agent_id'] ?? 0);
        $targetActive = (string)($_POST['target_active'] ?? '0') === '1';

        if ($agentId <= 0) {
            $flashError = 'ID agente non valido.';
        } else {
            $res = $api->request('PATCH', "agents/{$agentId}", ['is_active' => $targetActive]);
            if (!empty($res['ok'])) {
                $flashSuccess = $targetActive
                    ? "Agente #{$agentId} attivato."
                    : "Agente #{$agentId} disattivato.";
            } else {
                $flashError = 'Errore cambio stato agente: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($formAction === 'delete') {
        $agentId = (int)($_POST['agent_id'] ?? 0);
        if ($agentId <= 0) {
            $flashError = 'ID agente non valido.';
        } else {
            $res = $api->request('DELETE', "agents/{$agentId}");
            if (!empty($res['ok'])) {
                $flashSuccess = "Agente #{$agentId} rimosso definitivamente.";
            } else {
                $flashError = 'Errore rimozione agente: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    }
}

$networksRes = $api->request('GET', 'networks');
$networks = (!empty($networksRes['ok']) && is_array($networksRes['data'])) ? $networksRes['data'] : [];

$agentsRes = $api->request('GET', 'agents');
$agents = (!empty($agentsRes['ok']) && is_array($agentsRes['data'])) ? $agentsRes['data'] : [];
?>
<div id="agentsPage" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>">

<?php if ($issuedTokenInfo !== null): ?>
  <div class="card card-highlight">
    <h3>Token Agente Generato (Visibile Solo Ora)</h3>
    <p class="muted">
      Agente: <strong><?= htmlspecialchars((string)($issuedTokenInfo['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></strong>
      — Salva questo token nella configurazione dell'agente prima di lasciare la pagina.
    </p>
    <p><code><?= htmlspecialchars((string)($issuedTokenInfo['token'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></p>
  </div>
<?php endif; ?>

<?php if ($canWriteAgents): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-agent">Registra Nuovo Agente di Scansione</button>
</div>

<dialog id="modal-new-agent" class="modal" aria-labelledby="modal-new-agent-title">
  <div class="modal-header">
    <h3 id="modal-new-agent-title">Registra Nuovo Agente di Scansione</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="agent_action" value="create">
    <p class="muted">Crea un nuovo agente, assegnalo a un segmento di rete e ottieni il token di autenticazione.</p>
    <div class="grid-2">
      <label>Nome Agente
        <input type="text" name="name" required placeholder="es. agent-dmz-01">
      </label>
      <label>Zona / Sede (opzionale)
        <input type="text" name="zone_label" placeholder="es. DMZ o Sede-Nord">
      </label>
      <label>Segmento di Rete Assegnato
        <select name="network_id">
          <option value="">— Nessun segmento specifico —</option>
          <?php foreach ($networks as $net): ?>
            <option value="<?= (int)($net['id'] ?? 0) ?>">
              <?= htmlspecialchars((string)($net['name'] ?? '') . ' (' . (string)($net['cidr'] ?? '') . ')', ENT_QUOTES, 'UTF-8') ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Registra Agente</button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2>Agenti Registrati</h2>
  <p class="muted">Configura nome, zona e segmento di rete, oppure attiva/disattiva o rimuovi un singolo agente.</p>

  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Nome</th>
        <th>Zona</th>
        <th>Segmento</th>
        <th>Capacità Tool</th>
        <th>Stato &amp; Telemetria</th>
        <?php if ($canWriteAgents): ?>
          <th>Azioni</th>
        <?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($agents as $ag): ?>
        <?php
          $agId = (int)($ag['id'] ?? 0);
          $agName = (string)($ag['name'] ?? '');
          $agZone = (string)($ag['zone_label'] ?? '');
          $agNetId = (isset($ag['network_id']) && $ag['network_id'] !== null) ? (int)$ag['network_id'] : null;
          $agNetName = (string)($ag['network_name'] ?? '');
          $agStatus = (string)($ag['status'] ?? 'offline');
          $isActive = !empty($ag['is_active']);
          $lastHb = (string)($ag['last_heartbeat'] ?? '-');
          $agIp = (string)($ag['ip_address'] ?? '-');
          $confirmMsgJs = htmlspecialchars(
              json_encode("Rimuovere definitivamente l'agente \"{$agName}\"?", JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP),
              ENT_QUOTES,
              'UTF-8'
          );
        ?>
        <tr>
          <td><code>#<?= $agId ?></code></td>
          <td><strong><?= htmlspecialchars($agName, ENT_QUOTES, 'UTF-8') ?></strong></td>
          <td><?= $agZone !== '' ? htmlspecialchars($agZone, ENT_QUOTES, 'UTF-8') : '<span class="muted">—</span>' ?></td>
          <td><?= $agNetName !== '' ? '<code>' . htmlspecialchars($agNetName, ENT_QUOTES, 'UTF-8') . '</code>' : '<span class="muted">—</span>' ?></td>

          <td>
            <?php
              $caps = is_array($ag['capabilities'] ?? null) ? $ag['capabilities'] : [];
              foreach (['nmap', 'whatweb', 'nuclei', 'snmp'] as $toolName) {
                  $toolInfo = $caps[$toolName] ?? ($toolName === 'snmp' ? ($caps['snmpbulkwalk'] ?? null) : null);
                  $toolAvailable = is_array($toolInfo) ? !empty($toolInfo['available']) : !empty($toolInfo);
                  echo '<span class="badge ' . ($toolAvailable ? 'badge-up' : 'badge-down') . '">'
                      . strtoupper($toolName) . '</span> ';
              }
            ?>
            <?php if (!empty($caps['checked_at'])): ?>
              <div class="muted telemetry-meta">Check: <?= htmlspecialchars((string)$caps['checked_at'], ENT_QUOTES, 'UTF-8') ?></div>
            <?php endif; ?>
          </td>

          <td>
            <div>
              <span class="badge <?= $agStatus === 'online' ? 'badge-up' : ($agStatus === 'busy' ? '' : 'badge-down') ?>">
                <?= htmlspecialchars($agStatus, ENT_QUOTES, 'UTF-8') ?>
              </span>
              <span class="badge <?= $isActive ? 'badge-up' : 'badge-down' ?>">
                <?= $isActive ? 'Abilitato' : 'Disattivato' ?>
              </span>
            </div>
            <div class="muted telemetry-meta">
              IP: <code><?= htmlspecialchars($agIp, ENT_QUOTES, 'UTF-8') ?></code> · Heartbeat: <?= htmlspecialchars($lastHb, ENT_QUOTES, 'UTF-8') ?>
            </div>
          </td>

          <?php if ($canWriteAgents): ?>
            <td>
              <div class="action-group">
                <button type="button" class="btn btn-sm"
                        data-open-modal="modal-edit-agent"
                        data-edit-agent
                        data-agent-id="<?= $agId ?>"
                        data-agent-name="<?= htmlspecialchars($agName, ENT_QUOTES, 'UTF-8') ?>"
                        data-agent-zone="<?= htmlspecialchars($agZone, ENT_QUOTES, 'UTF-8') ?>"
                        data-agent-network-id="<?= $agNetId !== null ? $agNetId : '' ?>"
                        data-agent-active="<?= $isActive ? '1' : '0' ?>"
                        title="Modifica agente">
                  <i class="fa-solid fa-pen" aria-hidden="true"></i>
                </button>

                <form method="post" class="inline-form">
                  <input type="hidden" name="agent_action" value="toggle_active">
                  <input type="hidden" name="agent_id" value="<?= $agId ?>">
                  <input type="hidden" name="target_active" value="<?= $isActive ? '0' : '1' ?>">
                  <button type="submit" class="btn btn-sm">
                    <?= $isActive ? 'Disattiva' : 'Attiva' ?>
                  </button>
                </form>

                <form method="post" class="inline-form"
                      onsubmit="return confirm(<?= $confirmMsgJs ?>);">
                  <input type="hidden" name="agent_action" value="delete">
                  <input type="hidden" name="agent_id" value="<?= $agId ?>">
                  <button type="submit" class="btn btn-sm btn-danger">
                    Rimuovi
                  </button>
                </form>
              </div>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>

      <?php if (!$agents): ?>
        <tr><td colspan="<?= $canWriteAgents ? 7 : 6 ?>" class="muted">Nessun agente registrato al momento.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

<?php if ($canWriteAgents): ?>
<dialog id="modal-edit-agent" class="modal" aria-labelledby="modal-edit-agent-title">
  <div class="modal-header">
    <h3 id="modal-edit-agent-title">Modifica Agente</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body" id="editAgentForm">
    <input type="hidden" name="agent_action" value="update">
    <input type="hidden" name="agent_id" value="" data-edit-agent-field="agent_id">
    <div class="grid-2">
      <label>Nome Agente
        <input type="text" name="name" required data-edit-agent-field="name">
      </label>
      <label>Zona / Sede (opzionale)
        <input type="text" name="zone_label" data-edit-agent-field="zone_label">
      </label>
      <label>Segmento di Rete Assegnato
        <select name="network_id" data-edit-agent-field="network_id">
          <option value="">— Nessun segmento specifico —</option>
          <?php foreach ($networks as $net): ?>
            <option value="<?= (int)($net['id'] ?? 0) ?>">
              <?= htmlspecialchars((string)($net['name'] ?? '') . ' (' . (string)($net['cidr'] ?? '') . ')', ENT_QUOTES, 'UTF-8') ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label class="checkbox-inline form-submit-end">
        <input type="checkbox" name="is_active" value="1" class="checkbox-auto" data-edit-agent-field="is_active">
        <span>Attivo</span>
      </label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Salva</button>
    </div>
  </form>

  <form method="post" class="modal-body" id="resetAgentTokenForm" style="border-top: 1px solid var(--border-subtle);"
        data-confirm="Reimpostare la chiave di autenticazione? Il vecchio token non sarà più valido.">
    <input type="hidden" name="agent_action" value="reset_token">
    <input type="hidden" name="agent_id" value="" data-edit-agent-field="agent_id">
    <p class="muted">Reimposta la chiave di autenticazione dell'agente. Il vecchio token non sarà più valido.</p>
    <div class="modal-actions" style="margin-top: 0; padding-top: 0; border-top: 0;">
      <button type="submit" class="btn btn-danger">Reimposta Chiave</button>
    </div>
  </form>
</dialog>
<?php endif; ?>

</div>
<script src="/js/modals.js" defer></script>
<script src="/js/agents.js" defer></script>
