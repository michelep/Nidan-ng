<?php
/**
 * Vista di gestione agenti di scansione distribuiti per Nidan-ng.
 *
 * Cosa fa questo codice:
 * - Permette di registrare un nuovo agente associandolo a uno o più segmenti di rete e mostra il token una tantum.
 * - Consente di modificare nome, zona, segmenti di rete, configurazione SNMP opzionale e stato attivo, o reimpostare la chiave.
 * - Espone telemetria base (stato, versione, heartbeat, IP e capacità tool) rispetto ai permessi ACL su `agents`.
 */

declare(strict_types=1);

require_once __DIR__ . '/partials/net_picker.php';

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteAgents = !empty($perms['agents']['write']) || !empty($myAcl['is_admin']);
$issuedTokenInfo = null;
$tokenWasReset = false;
$activeModal = null;
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
$csrfToken = \Nidan\Auth\SessionAuth::csrfToken();

$extractNetworkIds = static function (): array {
    $raw = $_POST['network_ids'] ?? [];
    if (!is_array($raw)) {
        return [];
    }
    $ids = [];
    foreach ($raw as $value) {
        if (!is_int($value) && !is_string($value)) {
            continue;
        }
        $id = (int)$value;
        if ($id > 0 && !in_array($id, $ids, true)) {
            $ids[] = $id;
        }
    }
    return $ids;
};

$extractSeedIps = static function (): array {
    $raw = $_POST['snmp_seed_ips'] ?? '';
    if (is_array($raw)) {
        $raw = implode("\n", array_map('strval', $raw));
    }
    $parts = preg_split('/[\s,]+/', trim((string)$raw)) ?: [];
    return array_values(array_filter(array_map('trim', $parts), static fn(string $value): bool => $value !== ''));
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $formAction = (string)($_POST['agent_action'] ?? '');
    $snmpProfileFieldPresent = array_key_exists('snmp_profile_id', $_POST);
    $snmpProfileRaw = trim((string)($_POST['snmp_profile_id'] ?? ''));
    $snmpProfileId = $snmpProfileRaw !== '' && ctype_digit($snmpProfileRaw) && (int)$snmpProfileRaw > 0
        ? (int)$snmpProfileRaw
        : null;
    $csrfValid = \Nidan\Auth\SessionAuth::verifyCsrf((string)($_POST['csrf_token'] ?? ''));

    if (!$csrfValid) {
        $flashError = $t('CSRF token non valido. Ricarica la pagina e riprova.');
    } elseif (!$canWriteAgents) {
        $flashError = $t('Non hai i permessi di scrittura sulla funzionalità Agenti.');
    } elseif ($formAction === 'create') {
        $name = trim((string)($_POST['name'] ?? ''));
        $zoneLabel = trim((string)($_POST['zone_label'] ?? ''));
        $networkIds = $extractNetworkIds();
        $seedIps = $extractSeedIps();

        if ($name === '') {
            $flashError = $t("Il nome dell'agente è obbligatorio.");
            $activeModal = 'modal-new-agent';
        } else {
            $body = [
                'name' => $name,
                'zone_label' => $zoneLabel !== '' ? $zoneLabel : null,
                'network_ids' => $networkIds,
                'snmp_profile_id' => $snmpProfileFieldPresent ? $snmpProfileId : null,
                'snmp_seed_ips' => $seedIps,
            ];
            $res = $api->request('POST', 'agents', $body);
            if (!empty($res['ok']) && is_array($res['data'])) {
                $issuedTokenInfo = $res['data'];
                $flashSuccess = $t('Agente "{name}" registrato. Copia ora il token generato.', ['name' => $name]);
            } else {
                $flashError = $t('Errore registrazione agente: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
                $activeModal = 'modal-new-agent';
            }
        }
    } elseif ($formAction === 'update') {
        $agentId = (int)($_POST['agent_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $zoneLabel = trim((string)($_POST['zone_label'] ?? ''));
        $networkIds = $extractNetworkIds();
        $seedIps = $extractSeedIps();
        $isActive = isset($_POST['is_active']);

        if ($agentId <= 0 || $name === '') {
            $flashError = $t('ID agente o nome non valido.');
        } else {
            $body = [
                'name' => $name,
                'zone_label' => $zoneLabel,
                'network_ids' => $networkIds,
                'snmp_seed_ips' => $seedIps,
                'is_active' => $isActive,
            ];
            if ($snmpProfileFieldPresent) {
                $body['snmp_profile_id'] = $snmpProfileId;
            }
            $res = $api->request('PATCH', "agents/{$agentId}", $body);
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Configurazione agente #{id} aggiornata.', ['id' => $agentId]);
            } else {
                $flashError = $t('Errore aggiornamento agente: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($formAction === 'reset_token') {
        $agentId = (int)($_POST['agent_id'] ?? 0);
        $resetConfirmed = (string)($_POST['confirm_reset'] ?? '') === '1';
        if ($agentId <= 0) {
            $flashError = $t('ID agente non valido.');
        } elseif (!$resetConfirmed) {
            $flashError = $t('Conferma la rigenerazione della chiave per continuare.');
        } else {
            $res = $api->request('POST', "agents/{$agentId}/reset-token");
            if (!empty($res['ok']) && is_array($res['data'])) {
                $issuedTokenInfo = $res['data'];
                $tokenWasReset = true;
                $flashSuccess = $t('Token agente rigenerato. Copia ora il nuovo token.');
            } else {
                $flashError = $t('Errore rigenerazione token: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($formAction === 'toggle_active') {
        $agentId = (int)($_POST['agent_id'] ?? 0);
        $targetActive = (string)($_POST['target_active'] ?? '0') === '1';

        if ($agentId <= 0) {
            $flashError = $t('ID agente non valido.');
        } else {
            $res = $api->request('PATCH', "agents/{$agentId}", ['is_active' => $targetActive]);
            if (!empty($res['ok'])) {
                $flashSuccess = $targetActive
                    ? $t('Agente #{id} attivato.', ['id' => $agentId])
                    : $t('Agente #{id} disattivato.', ['id' => $agentId]);
            } else {
                $flashError = $t('Errore cambio stato agente: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($formAction === 'delete') {
        $agentId = (int)($_POST['agent_id'] ?? 0);
        if ($agentId <= 0) {
            $flashError = $t('ID agente non valido.');
        } else {
            $res = $api->request('DELETE', "agents/{$agentId}");
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Agente #{id} rimosso definitivamente.', ['id' => $agentId]);
            } else {
                $flashError = $t('Errore rimozione agente: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    }
}

$sitesRes = $api->request('GET', 'sites');
$sites = (!empty($sitesRes['ok']) && is_array($sitesRes['data'])) ? $sitesRes['data'] : [];

$pickerOverrideRaw = strtolower(trim((string)($_GET['net_picker_mode'] ?? (getenv('NIDAN_NET_PICKER_MODE') ?: ''))));
$pickerOverride = in_array($pickerOverrideRaw, ['list', 'tree', 'remote'], true) ? $pickerOverrideRaw : '';
$networkFetchLimit = 151;
if ($pickerOverride === 'remote') {
    $networkFetchLimit = 1;
} elseif ($pickerOverride === 'list' || $pickerOverride === 'tree') {
    $networkFetchLimit = 2000;
}
$networksRes = $api->request('GET', 'networks?limit=' . $networkFetchLimit);
$networks = (!empty($networksRes['ok']) && is_array($networksRes['data'])) ? $networksRes['data'] : [];
$pickerMode = nidan_net_picker_resolve_mode(count($networks), count($sites), $pickerOverride);
$pickerNetworks = $pickerMode === 'remote' ? [] : $networks;

$agentsRes = $api->request('GET', 'agents');
$agents = (!empty($agentsRes['ok']) && is_array($agentsRes['data'])) ? $agentsRes['data'] : [];

$snmpProfilesRes = $api->request('GET', 'snmp-profiles');
$snmpProfilesAvailable = !empty($snmpProfilesRes['ok']) && is_array($snmpProfilesRes['data']);
$snmpProfiles = $snmpProfilesAvailable ? $snmpProfilesRes['data'] : [];

$agentOverlapAssignments = [];
foreach ($agents as $ag) {
    $agId = (int)($ag['id'] ?? 0);
    if ($agId <= 0) {
        continue;
    }
    $agName = trim((string)($ag['name'] ?? '')) ?: ('#' . $agId);
    $agNetworks = is_array($ag['networks'] ?? null) ? $ag['networks'] : [];
    if (!$agNetworks && !empty($ag['network_id'])) {
        $agNetworks = [[
            'id' => (int)$ag['network_id'],
            'name' => (string)($ag['network_name'] ?? ''),
            'cidr' => (string)($ag['network_cidr'] ?? ''),
        ]];
    }
    foreach ($agNetworks as $agNet) {
        $linkId = (int)($agNet['id'] ?? 0);
        if ($linkId <= 0) {
            continue;
        }
        $agentOverlapAssignments[] = [
            'agent_id' => $agId,
            'agent_name' => $agName,
            'network_id' => $linkId,
            'network_name' => (string)($agNet['name'] ?? ''),
            'cidr' => trim((string)($agNet['cidr'] ?? '')),
        ];
    }
}
$agentOverlapsJson = json_encode(
    $agentOverlapAssignments,
    JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
) ?: '[]';
?>
<div id="agentsPage" data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>"
     data-agent-overlaps="<?= $esc($agentOverlapsJson) ?>"
     data-label-seed-invalid="<?= $esc($t('Inserisci IP o CIDR validi per i seed SNMP.')) ?>"
     data-label-overlap-warning="<?= $esc($t('Attenzione: i seguenti segmenti sono già coperti da altri agenti:')) ?>"
     data-label-reset-confirm="<?= $esc($t('Conferma la rigenerazione della chiave per continuare.')) ?>">

<?php if ($issuedTokenInfo !== null): ?>
  <div class="card card-highlight">
    <h3><?= $esc($t('Token Agente Generato (Visibile Solo Ora)')) ?></h3>
    <p class="muted">
      <?= $esc($t('Agente:')) ?> <strong><?= $esc((string)($issuedTokenInfo['name'] ?? '')) ?></strong>
      — <?= $esc($t("Salva questo token nella configurazione dell'agente prima di lasciare la pagina.")) ?>
    </p>
    <p><code><?= $esc((string)($issuedTokenInfo['token'] ?? '')) ?></code></p>
    <p class="muted">
      <?= $esc($tokenWasReset
          ? $t('Il nuovo token verrà mostrato una sola volta. Il token attuale verrà revocato immediatamente.')
          : $t('Il nuovo token verrà mostrato una sola volta.')) ?>
    </p>
  </div>
<?php endif; ?>

<?php if ($canWriteAgents): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-agent"><?= $esc($t('Registra Nuovo Agente di Scansione')) ?></button>
</div>

<dialog id="modal-new-agent" class="modal" aria-labelledby="modal-new-agent-title">
  <div class="modal-header">
    <h3 id="modal-new-agent-title"><?= $esc($t('Registra Nuovo Agente di Scansione')) ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
  </div>
  <form method="post" class="modal-body" data-agent-form>
    <input type="hidden" name="agent_action" value="create">
    <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
    <p class="muted"><?= $esc($t('Crea un nuovo agente, assegnalo a uno o più segmenti di rete e ottieni il token di autenticazione.')) ?></p>
    <div class="grid-2">
      <label><?= $esc($t('Nome Agente')) ?>
        <input type="text" name="name" required placeholder="es. agent-dmz-01">
      </label>
      <label><?= $esc($t('Zona / Sede (opzionale)')) ?>
        <input type="text" name="zone_label" placeholder="es. DMZ o Sede-Nord">
      </label>
    </div>

    <fieldset class="form-fieldset">
      <legend><?= $esc($t('Segmenti di Rete Assegnati (uno o più)')) ?></legend>
      <?php
      nidan_net_picker_render([
          'id' => 'agent-create-net-picker',
          'mode' => $pickerMode,
          'networks' => $pickerNetworks,
          'sites' => $sites,
          'mark_edit' => false,
      ]);
      ?>
      <p class="muted form-hint"><?= $esc($t('Un agente può essere assegnato a più segmenti di rete.')) ?></p>
    </fieldset>

    <fieldset class="form-fieldset">
      <legend><?= $esc($t('Configurazione SNMP (opzionale)')) ?></legend>
      <div class="grid-2">
        <label><?= $esc($t('Profilo SNMP (opzionale)')) ?>
          <select name="snmp_profile_id" <?= !$snmpProfilesAvailable ? 'disabled' : '' ?>>
            <?php if ($snmpProfilesAvailable): ?>
              <option value=""><?= $esc($t('— Nessun profilo —')) ?></option>
              <?php foreach ($snmpProfiles as $profile): ?>
                <option value="<?= (int)($profile['id'] ?? 0) ?>">
                  <?= $esc((string)($profile['name'] ?? '') . ' (' . strtoupper((string)($profile['version'] ?? '')) . ')') ?>
                </option>
              <?php endforeach; ?>
            <?php else: ?>
              <option value=""><?= $esc($t('Profili SNMP non disponibili.')) ?></option>
            <?php endif; ?>
          </select>
        </label>
        <label><?= $esc($t('Seed IP SNMP (opzionale)')) ?>
          <textarea name="snmp_seed_ips" rows="2"
                    placeholder="<?= $esc($t('es. 10.0.0.1, 10.0.1.0/24')) ?>"></textarea>
        </label>
      </div>
      <p class="muted form-hint"><?= $esc($t('Uno per riga o separati da virgola. Supporta IP e CIDR.')) ?></p>
      <div class="alert alert-err" data-agent-seed-error role="alert" hidden></div>
    </fieldset>

    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
      <button type="submit" class="btn btn-primary"><?= $esc($t('Registra Agente')) ?></button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2><?= $esc($t('Agenti Registrati')) ?></h2>
  <p class="muted"><?= $esc($t('Configura nome, zona e segmenti di rete, oppure attiva/disattiva o rimuovi un singolo agente.')) ?></p>

  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th><?= $esc($t('Nome')) ?></th>
        <th><?= $esc($t('Zona')) ?></th>
        <th><?= $esc($t('Segmenti di Rete')) ?></th>
        <th><?= $esc($t('Capacità Tool')) ?></th>
        <th><?= $esc($t('Stato & Telemetria')) ?></th>
        <?php if ($canWriteAgents): ?>
          <th><?= $esc($t('Azioni')) ?></th>
        <?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($agents as $ag): ?>
        <?php
          $agId = (int)($ag['id'] ?? 0);
          $agName = (string)($ag['name'] ?? '');
          $agZone = (string)($ag['zone_label'] ?? '');
          $agNetworks = is_array($ag['networks'] ?? null) ? $ag['networks'] : [];
          if (!$agNetworks && !empty($ag['network_id'])) {
              $agNetworks = [[
                  'id' => (int)$ag['network_id'],
                  'name' => (string)($ag['network_name'] ?? ''),
                  'cidr' => (string)($ag['network_cidr'] ?? ''),
              ]];
          }
          $agNetworkIds = [];
          $agNetworksPayload = [];
          foreach ($agNetworks as $agNet) {
              $nid = (int)($agNet['id'] ?? 0);
              if ($nid > 0 && !in_array($nid, $agNetworkIds, true)) {
                  $agNetworkIds[] = $nid;
                  $agNetworksPayload[] = [
                      'id' => $nid,
                      'name' => (string)($agNet['name'] ?? ('#' . $nid)),
                      'cidr' => (string)($agNet['cidr'] ?? ''),
                  ];
              }
          }
          $agNetworksJson = json_encode(
              $agNetworksPayload,
              JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
          ) ?: '[]';
          $agStatus = (string)($ag['status'] ?? 'offline');
          $agVersion = (string)($ag['version'] ?? '');
          $isActive = !empty($ag['is_active']);
          $lastHbRaw = (string)($ag['last_heartbeat'] ?? '');
          $lastHb = $lastHbRaw !== '' ? $lastHbRaw : '-';
          $agIp = (string)($ag['ip_address'] ?? '');
          $agSnmpProfileId = isset($ag['snmp_profile_id']) && $ag['snmp_profile_id'] !== null
              ? (int)$ag['snmp_profile_id']
              : null;
          $agSnmpProfileName = (string)($ag['snmp_profile_name'] ?? '');
          $agSeedIps = is_array($ag['snmp_seed_ips'] ?? null) ? $ag['snmp_seed_ips'] : [];
          $agSeedIpsDisplay = implode(', ', array_map('strval', $agSeedIps));
          $deleteConfirm = $t("Rimuovere definitivamente l'agente \"{name}\"?", ['name' => $agName]);
        ?>
        <tr>
          <td><code>#<?= $agId ?></code></td>
          <td><strong><?= $esc($agName) ?></strong></td>
          <td><?= $agZone !== '' ? $esc($agZone) : '<span class="muted">—</span>' ?></td>
          <td>
            <?php if ($agNetworks): ?>
              <div class="action-group" style="gap:4px;">
                <?php foreach ($agNetworks as $agNet): ?>
                  <?php $agNetLabel = trim((string)($agNet['name'] ?? '')); ?>
                  <code title="<?= $esc((string)($agNet['cidr'] ?? '')) ?>"><?= $esc($agNetLabel !== '' ? $agNetLabel : ('#' . (int)($agNet['id'] ?? 0))) ?></code>
                <?php endforeach; ?>
              </div>
            <?php else: ?>
              <span class="muted">—</span>
            <?php endif; ?>
          </td>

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
              <div class="muted telemetry-meta">Check: <?= $esc((string)$caps['checked_at']) ?></div>
            <?php endif; ?>
          </td>

          <td>
            <div>
              <span class="badge <?= $agStatus === 'online' ? 'badge-up' : ($agStatus === 'busy' ? '' : 'badge-down') ?>">
                <?= $esc($agStatus) ?>
              </span>
              <span class="badge <?= $isActive ? 'badge-up' : 'badge-down' ?>">
                <?= $esc($isActive ? $t('Abilitato') : $t('Disattivato')) ?>
              </span>
            </div>
            <div class="muted telemetry-meta">
              IP: <code><?= $esc($agIp !== '' ? $agIp : '-') ?></code> · Heartbeat: <?= $esc($lastHb) ?>
            </div>
            <?php if ($agSnmpProfileName !== '' || $agSeedIpsDisplay !== ''): ?>
              <div class="muted telemetry-meta">
                SNMP:
                <?php if ($agSnmpProfileName !== ''): ?><code><?= $esc($agSnmpProfileName) ?></code><?php endif; ?>
                <?php if ($agSeedIpsDisplay !== ''): ?> · <?= $esc($agSeedIpsDisplay) ?><?php endif; ?>
              </div>
            <?php endif; ?>
          </td>

          <?php if ($canWriteAgents): ?>
            <td>
              <div class="action-group">
                <button type="button" class="btn btn-sm"
                        data-open-modal="modal-edit-agent"
                        data-edit-agent
                        data-agent-id="<?= $agId ?>"
                        data-agent-name="<?= $esc($agName) ?>"
                        data-agent-zone="<?= $esc($agZone) ?>"
                        data-agent-network-ids="<?= $esc(implode(',', $agNetworkIds)) ?>"
                        data-agent-networks="<?= $esc($agNetworksJson) ?>"
                        data-agent-active="<?= $isActive ? '1' : '0' ?>"
                        data-agent-status="<?= $esc($agStatus) ?>"
                        data-agent-version="<?= $esc($agVersion) ?>"
                        data-agent-last-heartbeat="<?= $esc($lastHbRaw) ?>"
                        data-agent-ip="<?= $esc($agIp) ?>"
                        data-agent-snmp-profile-id="<?= $agSnmpProfileId !== null ? $agSnmpProfileId : '' ?>"
                        data-agent-snmp-seed-ips="<?= $esc($agSeedIpsDisplay) ?>"
                        title="<?= $esc($t('Modifica agente')) ?>"
                        aria-label="<?= $esc($t('Modifica agente')) ?>">
                  <i class="fa-solid fa-pen" aria-hidden="true"></i>
                </button>

                <form method="post" class="inline-form">
                  <input type="hidden" name="agent_action" value="toggle_active">
                  <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
                  <input type="hidden" name="agent_id" value="<?= $agId ?>">
                  <input type="hidden" name="target_active" value="<?= $isActive ? '0' : '1' ?>">
                  <button type="submit" class="btn btn-sm">
                    <?= $esc($isActive ? $t('Disattiva') : $t('Attiva')) ?>
                  </button>
                </form>

                <form method="post" class="inline-form" data-confirm="<?= $esc($deleteConfirm) ?>">
                  <input type="hidden" name="agent_action" value="delete">
                  <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
                  <input type="hidden" name="agent_id" value="<?= $agId ?>">
                  <button type="submit" class="btn btn-sm btn-danger">
                    <?= $esc($t('Rimuovi')) ?>
                  </button>
                </form>
              </div>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>

      <?php if (!$agents): ?>
        <tr><td colspan="<?= $canWriteAgents ? 7 : 6 ?>" class="muted"><?= $esc($t('Nessun agente registrato al momento.')) ?></td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

<?php if ($canWriteAgents): ?>
<dialog id="modal-edit-agent" class="modal" aria-labelledby="modal-edit-agent-title">
  <div class="modal-header">
    <h3 id="modal-edit-agent-title"><?= $esc($t('Modifica Agente')) ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
  </div>
  <form method="post" class="modal-body" id="editAgentForm" data-agent-form>
    <input type="hidden" name="agent_action" value="update">
    <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
    <input type="hidden" name="agent_id" value="" data-edit-agent-field="agent_id">

    <div class="agent-modal-summary" aria-live="polite">
      <span class="agent-summary-item"><span class="muted"><?= $esc($t('Stato:')) ?></span> <span class="badge" data-agent-summary="status">—</span></span>
      <span class="agent-summary-item"><span class="muted"><?= $esc($t('Versione:')) ?></span> <code data-agent-summary="version">—</code></span>
      <span class="agent-summary-item"><span class="muted"><?= $esc($t('Ultimo heartbeat:')) ?></span> <span data-agent-summary="last_heartbeat">—</span></span>
      <span class="agent-summary-item"><span class="muted">IP:</span> <code data-agent-summary="ip">—</code></span>
    </div>

    <div class="grid-2">
      <label><?= $esc($t('Nome Agente')) ?>
        <input type="text" name="name" required data-edit-agent-field="name">
      </label>
      <label><?= $esc($t('Zona / Sede (opzionale)')) ?>
        <input type="text" name="zone_label" data-edit-agent-field="zone_label">
      </label>
      <label class="checkbox-inline form-submit-end">
        <input type="checkbox" name="is_active" value="1" class="checkbox-auto" data-edit-agent-field="is_active">
        <span><?= $esc($t('Attivo')) ?></span>
      </label>
    </div>

    <fieldset class="form-fieldset">
      <legend><?= $esc($t('Segmenti di Rete Assegnati (uno o più)')) ?></legend>
      <?php
      nidan_net_picker_render([
          'id' => 'agent-edit-net-picker',
          'mode' => $pickerMode,
          'networks' => $pickerNetworks,
          'sites' => $sites,
          'mark_edit' => true,
      ]);
      ?>
      <p class="muted form-hint"><?= $esc($t('Un agente può essere assegnato a più segmenti di rete.')) ?></p>
    </fieldset>

    <fieldset class="form-fieldset">
      <legend><?= $esc($t('Configurazione SNMP (opzionale)')) ?></legend>
      <div class="grid-2">
        <label><?= $esc($t('Profilo SNMP (opzionale)')) ?>
          <select name="snmp_profile_id" data-edit-agent-field="snmp_profile_id" <?= !$snmpProfilesAvailable ? 'disabled' : '' ?>>
            <?php if ($snmpProfilesAvailable): ?>
              <option value=""><?= $esc($t('— Nessun profilo —')) ?></option>
              <?php foreach ($snmpProfiles as $profile): ?>
                <option value="<?= (int)($profile['id'] ?? 0) ?>">
                  <?= $esc((string)($profile['name'] ?? '') . ' (' . strtoupper((string)($profile['version'] ?? '')) . ')') ?>
                </option>
              <?php endforeach; ?>
            <?php else: ?>
              <option value=""><?= $esc($t('Profili SNMP non disponibili.')) ?></option>
            <?php endif; ?>
          </select>
        </label>
        <label><?= $esc($t('Seed IP SNMP (opzionale)')) ?>
          <textarea name="snmp_seed_ips" rows="2"
                    data-edit-agent-field="snmp_seed_ips"
                    placeholder="<?= $esc($t('es. 10.0.0.1, 10.0.1.0/24')) ?>"></textarea>
        </label>
      </div>
      <p class="muted form-hint"><?= $esc($t('Uno per riga o separati da virgola. Supporta IP e CIDR.')) ?></p>
      <div class="alert alert-err" data-agent-seed-error role="alert" hidden></div>
    </fieldset>

    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
      <button type="submit" class="btn btn-primary"><?= $esc($t('Salva')) ?></button>
    </div>
  </form>

  <form method="post" class="modal-body" id="resetAgentTokenForm"
        style="border-top: 1px solid var(--border-subtle);">
    <input type="hidden" name="agent_action" value="reset_token">
    <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
    <input type="hidden" name="agent_id" value="" data-edit-agent-field="agent_id">
    <p class="muted"><?= $esc($t("Reimposta la chiave di autenticazione dell'agente. Il vecchio token verrà revocato immediatamente.")) ?></p>
    <div class="modal-actions" style="margin-top: 0; padding-top: 0; border-top: 0;">
      <button type="button" class="btn btn-danger" data-reset-start><?= $esc($t('Reimposta Chiave')) ?></button>
    </div>
    <div class="agent-reset-confirm" data-reset-panel hidden>
      <div class="alert alert-warn" role="alert">
        <?= $esc($t('Il nuovo token verrà mostrato una sola volta. Il token attuale verrà revocato immediatamente.')) ?>
      </div>
      <label class="checkbox-inline">
        <input type="checkbox" name="confirm_reset" value="1" data-reset-confirm>
        <span><?= $esc($t('Confermo di voler revocare il token attuale e generare un nuovo token.')) ?></span>
      </label>
      <div class="modal-actions">
        <button type="button" class="btn" data-reset-cancel><?= $esc($t('Annulla')) ?></button>
        <button type="submit" class="btn btn-danger"><?= $esc($t('Conferma rigenerazione')) ?></button>
      </div>
    </div>
  </form>
</dialog>
<?php endif; ?>

</div>
<script src="/js/modals.js" defer></script>
<script src="/js/net_picker.js" defer></script>
<script src="/js/agents.js" defer></script>
