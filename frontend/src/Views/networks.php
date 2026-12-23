<?php
/**
 * Vista di gestione reti di scansione e job di scansione di Nidan-ng.
 *
 * Cosa fa questo codice:
 * - Permette di creare nuovi segmenti di rete (`CIDR`) e avviare scansioni mirate (via agente o locali).
 * - Mostra l'elenco delle scansioni includendo `agent_name` e consente di ispezionare il payload dei risultati.
 * - Rispetta i permessi ACL (`read` / `write`) per la funzionalità `networks`.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteNetworks = !empty($perms['networks']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;
$editNetwork = null;
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $netAction = (string)($_POST['network_action'] ?? '');

    if (!$canWriteNetworks) {
        $flashError = 'Non hai i permessi di scrittura sulla funzionalità Reti monitorate.';
    } elseif ($netAction === 'create_network') {
        $name = trim((string)($_POST['name'] ?? ''));
        $cidr = trim((string)($_POST['cidr'] ?? ''));
        $description = trim((string)($_POST['description'] ?? ''));
        $isActive = isset($_POST['is_active']);

        if ($name === '' || $cidr === '') {
            $flashError = 'Nome e CIDR della rete sono obbligatori.';
            $activeModal = 'modal-new-network';
        } else {
            $res = $api->request('POST', 'networks', [
                'name' => $name,
                'cidr' => $cidr,
                'description' => $description !== '' ? $description : null,
                'is_active' => $isActive,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = "Rete '{$name}' ({$cidr}) creata.";
            } else {
                $flashError = 'Errore creazione rete: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-network';
            }
        }
    } elseif ($netAction === 'update_network') {
        $networkId = (int)($_POST['network_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $cidr = trim((string)($_POST['cidr'] ?? ''));
        $description = trim((string)($_POST['description'] ?? ''));
        $isActive = isset($_POST['is_active']);
        $siteRaw = trim((string)($_POST['site_id'] ?? ''));
        $siteId = $siteRaw !== '' && ctype_digit($siteRaw) && (int)$siteRaw > 0 ? (int)$siteRaw : null;
        $vlanRaw = trim((string)($_POST['vlan_id'] ?? ''));
        $vlanId = $vlanRaw !== '' && ctype_digit($vlanRaw) && (int)$vlanRaw >= 1 && (int)$vlanRaw <= 4094
            ? (int)$vlanRaw
            : null;
        $criticality = (string)($_POST['default_criticality'] ?? 'normal');
        if (!in_array($criticality, ['critical', 'important', 'relevant', 'normal', 'negligible'], true)) {
            $criticality = 'normal';
        }
        $editNetwork = [
            'id' => $networkId,
            'name' => $name,
            'cidr' => $cidr,
            'description' => $description,
            'site_id' => $siteId,
            'vlan_id' => $vlanId,
            'default_criticality' => $criticality,
            'is_active' => $isActive,
        ];
        if ($networkId <= 0 || $name === '' || $cidr === '') {
            $flashError = $t('Nome e CIDR della rete sono obbligatori.');
            $activeModal = 'modal-edit-network';
        } else {
            $res = $api->request('PATCH', "networks/{$networkId}", [
                'name' => $name,
                'cidr' => $cidr,
                'description' => $description !== '' ? $description : null,
                'is_active' => $isActive,
                'site_id' => $siteId,
                'vlan_id' => $vlanId,
                'default_criticality' => $criticality,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = $t("Rete '{name}' aggiornata.", ['name' => $name]);
            } else {
                $flashError = $t('Errore aggiornamento rete: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
                $activeModal = 'modal-edit-network';
            }
        }
    } elseif ($netAction === 'delete_network') {
        $networkId = (int)($_POST['network_id'] ?? 0);
        if ($networkId <= 0) {
            $flashError = $t('ID rete non valido.');
        } else {
            $res = $api->request('DELETE', "networks/{$networkId}");
            if (!empty($res['ok'])) {
                $deletedName = (string)($res['data']['name'] ?? ($_POST['network_name'] ?? ''));
                $flashSuccess = $t("Rete '{name}' eliminata.", ['name' => $deletedName]);
            } else {
                $flashError = $t('Errore eliminazione rete: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($netAction === 'run_scan') {
        $targets = trim((string)($_POST['targets'] ?? ''));
        $networkIdRaw = trim((string)($_POST['network_id'] ?? ''));
        $agentIdRaw = trim((string)($_POST['agent_id'] ?? ''));
        $scanType = (string)($_POST['scan_type'] ?? 'both');
        $scanMode = (string)($_POST['scan_mode'] ?? 'standard');
        $tcpPorts = trim((string)($_POST['tcp_ports'] ?? ''));
        $udpPorts = trim((string)($_POST['udp_ports'] ?? ''));
        $timeoutRaw = trim((string)($_POST['timeout'] ?? ''));

        if ($targets === '') {
            $flashError = 'Specifica almeno un target (IP, lista o CIDR).';
            $activeModal = 'modal-run-scan';
        } else {
            $body = [
                'targets' => $targets,
                'network_id' => $networkIdRaw !== '' ? (int)$networkIdRaw : null,
                'agent_id' => $agentIdRaw !== '' ? (int)$agentIdRaw : null,
                'scan_type' => $scanType,
                'scan_mode' => $scanMode,
                'tcp_ports' => $tcpPorts !== '' ? $tcpPorts : null,
                'udp_ports' => $udpPorts !== '' ? $udpPorts : null,
                'timeout' => $timeoutRaw !== '' ? (float)$timeoutRaw : null,
            ];
            $res = $api->request('POST', 'scans', $body);
            if (!empty($res['ok'])) {
                $jobId = (int)($res['data']['job_id'] ?? 0);
                $agName = (string)($res['data']['agent_name'] ?? '-');
                $flashSuccess = "Scansione #{$jobId} accodata (agente: {$agName}).";
            } else {
                $flashError = 'Errore avvio scansione: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-run-scan';
            }
        }
    }
}

$networksRes = $api->request('GET', 'networks');
$networks = (!empty($networksRes['ok']) && is_array($networksRes['data'])) ? $networksRes['data'] : [];

$sitesRes = $api->request('GET', 'sites');
$sites = (!empty($sitesRes['ok']) && is_array($sitesRes['data'])) ? $sitesRes['data'] : [];

$agentsRes = $api->request('GET', 'agents');
$agents = (!empty($agentsRes['ok']) && is_array($agentsRes['data'])) ? $agentsRes['data'] : [];

$scansPerPage = 15;
$scansPage = max(1, (int)($_GET['spg'] ?? 1));
$fetchScansPage = function (int $page) use ($api, $scansPerPage): array {
    $offset = ($page - 1) * $scansPerPage;
    $res = $api->request('GET', "scans/paged?limit={$scansPerPage}&offset={$offset}");
    if (!empty($res['ok']) && is_array($res['data'])) {
        return [
            'items' => is_array($res['data']['items'] ?? null) ? $res['data']['items'] : [],
            'total' => (int)($res['data']['total'] ?? 0),
        ];
    }
    return ['items' => [], 'total' => 0];
};
$scansResult = $fetchScansPage($scansPage);
$scans = $scansResult['items'];
$scansTotal = $scansResult['total'];
$scansTotalPages = max(1, (int)ceil($scansTotal / $scansPerPage));
if ($scansPage > $scansTotalPages) {
    $scansPage = $scansTotalPages;
    $scansResult = $fetchScansPage($scansPage);
    $scans = $scansResult['items'];
    $scansTotal = $scansResult['total'];
}
$scansPageUrl = function (int $page): string {
    return '?page=networks&spg=' . $page;
};

$criticalityOptions = [
    'critical' => 'Critico',
    'important' => 'Importante',
    'relevant' => 'Rilevante',
    'normal' => 'Normale',
    'negligible' => 'Trascurabile',
];

$editId = (int)($editNetwork['id'] ?? 0);
$editName = (string)($editNetwork['name'] ?? '');
$editCidr = (string)($editNetwork['cidr'] ?? '');
$editDescription = (string)($editNetwork['description'] ?? '');
$editSiteId = isset($editNetwork['site_id']) ? (int)$editNetwork['site_id'] : 0;
$editVlanId = isset($editNetwork['vlan_id']) ? (int)$editNetwork['vlan_id'] : 0;
$editCriticality = (string)($editNetwork['default_criticality'] ?? 'normal');
$editActive = $editNetwork === null ? true : !empty($editNetwork['is_active']);

$formatNextScan = function (?string $raw): array {
    if ($raw === null || trim($raw) === '') {
        return [
            'label' => \Nidan\I18n\LangTools::t('Nessuna pianificazione'),
            'title' => '',
            'has_value' => false,
        ];
    }
    try {
        $dt = new \DateTimeImmutable($raw, new \DateTimeZone('UTC'));
    } catch (\Exception $exc) {
        return ['label' => $raw, 'title' => $raw, 'has_value' => true];
    }
    $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    $diff = $dt->getTimestamp() - $now->getTimestamp();
    if ($diff <= 0) {
        $label = \Nidan\I18n\LangTools::t('adesso');
    } elseif ($diff < 60) {
        $label = \Nidan\I18n\LangTools::t('tra meno di un minuto');
    } elseif ($diff < 3600) {
        $mins = max(1, (int) floor($diff / 60));
        $label = $mins === 1
            ? \Nidan\I18n\LangTools::t('tra {n} minuto', ['n' => $mins])
            : \Nidan\I18n\LangTools::t('tra {n} minuti', ['n' => $mins]);
    } elseif ($diff < 86400) {
        $hours = max(1, (int) floor($diff / 3600));
        $label = $hours === 1
            ? \Nidan\I18n\LangTools::t('tra {n} ora', ['n' => $hours])
            : \Nidan\I18n\LangTools::t('tra {n} ore', ['n' => $hours]);
    } else {
        $days = max(1, (int) floor($diff / 86400));
        $label = $days === 1
            ? \Nidan\I18n\LangTools::t('tra {n} giorno', ['n' => $days])
            : \Nidan\I18n\LangTools::t('tra {n} giorni', ['n' => $days]);
    }
    return [
        'label' => $label,
        'title' => $dt->format('Y-m-d H:i:s') . ' UTC',
        'has_value' => true,
    ];
};
?>
<div id="networksPage" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>">

<?php if ($canWriteNetworks): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-network">Nuovo segmento di Rete</button>
  <button type="button" class="btn" data-open-modal="modal-run-scan">Avvia scansione manuale</button>
</div>

<dialog id="modal-new-network" class="modal" aria-labelledby="modal-new-network-title">
  <div class="modal-header">
    <h3 id="modal-new-network-title">Nuovo Segmento di Rete</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="network_action" value="create_network">
    <div class="grid-2">
      <label>Nome Rete
        <input type="text" name="name" required placeholder="es. DMZ-Produzione">
      </label>
      <label>CIDR
        <input type="text" name="cidr" required placeholder="es. 10.10.20.0/24">
      </label>
      <label>Descrizione
        <input type="text" name="description" placeholder="Note sul segmento">
      </label>
      <label class="checkbox-inline form-submit-end">
        <input type="checkbox" name="is_active" value="1" checked class="checkbox-auto">
        <span>Attiva</span>
      </label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Aggiungi Rete</button>
    </div>
  </form>
</dialog>

<dialog id="modal-run-scan" class="modal" aria-labelledby="modal-run-scan-title">
  <div class="modal-header">
    <h3 id="modal-run-scan-title">Avvia Scansione Manuale</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="network_action" value="run_scan">
    <div class="grid-2">
      <label>Target (IP, lista separata da virgola o CIDR)
        <input type="text" name="targets" required placeholder="es. 192.168.1.10 o 10.0.1.0/28">
      </label>
      <label>Segmento di Rete (opzionale)
        <select name="network_id">
          <option value="">— Nessun segmento —</option>
          <?php foreach ($networks as $net): ?>
            <option value="<?= (int)($net['id'] ?? 0) ?>">
              <?= htmlspecialchars((string)($net['name'] ?? '') . ' (' . (string)($net['cidr'] ?? '') . ')', ENT_QUOTES, 'UTF-8') ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label>Agente (opzionale — se vuoto usa l'agente del segmento)
        <select name="agent_id">
          <option value="">— Automatico da segmento —</option>
          <?php foreach ($agents as $ag): ?>
            <option value="<?= (int)($ag['id'] ?? 0) ?>">
              <?= htmlspecialchars((string)($ag['name'] ?? '') . (!empty($ag['network_name']) ? ' [' . $ag['network_name'] . ']' : ''), ENT_QUOTES, 'UTF-8') ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label>Protocollo
        <select name="scan_type">
          <option value="both" selected>TCP + UDP</option>
          <option value="tcp">Solo TCP</option>
          <option value="udp">Solo UDP</option>
        </select>
      </label>
      <label>Modalità
        <select name="scan_mode">
          <option value="quick">quick</option>
          <option value="standard" selected>standard</option>
          <option value="deep">deep</option>
          <option value="banner_only">banner_only</option>
        </select>
      </label>
      <label>Porte TCP (opzionale)
        <input type="text" name="tcp_ports" placeholder="es. 22,80,443,8000-8080">
      </label>
      <label>Porte UDP (opzionale)
        <input type="text" name="udp_ports" placeholder="es. 53,123,161">
      </label>
      <label>Timeout Socket (sec, opzionale)
        <input type="number" step="0.1" min="0.1" max="30" name="timeout" placeholder="1.0">
      </label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Avvia Scansione</button>
    </div>
  </form>
</dialog>

<dialog id="modal-edit-network" class="modal" aria-labelledby="modal-edit-network-title">
  <div class="modal-header">
    <h3 id="modal-edit-network-title"><?= $esc($t('Modifica Segmento di Rete')) ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
  </div>
  <form method="post" class="modal-body" id="editNetworkForm">
    <input type="hidden" name="network_action" value="update_network">
    <input type="hidden" name="network_id" value="<?= $editId ?>">
    <div class="grid-2">
      <label><?= $esc($t('Nome Rete')) ?>
        <input type="text" name="name" required maxlength="150" value="<?= $esc($editName) ?>" placeholder="es. DMZ-Produzione">
      </label>
      <label>CIDR
        <input type="text" name="cidr" required maxlength="64" value="<?= $esc($editCidr) ?>" placeholder="es. 10.10.20.0/24">
      </label>
      <label><?= $esc($t('Descrizione')) ?>
        <input type="text" name="description" value="<?= $esc($editDescription) ?>" placeholder="Note sul segmento">
      </label>
      <label><?= $esc($t('Sito')) ?>
        <select name="site_id">
          <option value=""><?= $esc($t('— Nessun sito —')) ?></option>
          <?php foreach ($sites as $site): ?>
            <?php $siteOptionId = (int)($site['id'] ?? 0); ?>
            <option value="<?= $siteOptionId ?>" <?= $editSiteId === $siteOptionId ? 'selected' : '' ?>>
              <?= $esc((string)($site['name'] ?? '')) ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label>VLAN ID
        <input type="number" name="vlan_id" min="1" max="4094" value="<?= $editVlanId > 0 ? $editVlanId : '' ?>">
      </label>
      <label><?= $esc($t('Criticità predefinita')) ?>
        <select name="default_criticality">
          <?php foreach ($criticalityOptions as $critValue => $critLabel): ?>
            <option value="<?= $esc($critValue) ?>" <?= $editCriticality === $critValue ? 'selected' : '' ?>>
              <?= $esc($t($critLabel)) ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label class="checkbox-inline form-submit-end">
        <input type="checkbox" name="is_active" value="1" class="checkbox-auto" <?= $editActive ? 'checked' : '' ?>>
        <span><?= $esc($t('Attiva')) ?></span>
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
  <h2>Reti Configurate</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Nome</th>
        <th>CIDR</th>
        <th>Stato</th>
        <th>Prossima scansione</th>
        <th>Creata il</th>
        <th>Descrizione</th>
        <?php if ($canWriteNetworks): ?><th>Azioni</th><?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($networks as $net): ?>
        <?php
          $nid = (int)($net['id'] ?? 0);
          $createdRaw = (string)($net['created_at'] ?? '');
          $createdDisplay = $createdRaw !== '' ? str_replace('T', ' ', substr($createdRaw, 0, 19)) : '-';
          $nextScan = $formatNextScan(isset($net['next_scan_at']) ? (string)$net['next_scan_at'] : null);
        ?>
        <tr>
          <td><code>#<?= $nid ?></code></td>
          <td><strong><?= htmlspecialchars((string)($net['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></strong></td>
          <td><code><?= htmlspecialchars((string)($net['cidr'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></td>
          <td>
            <span class="badge <?= !empty($net['is_active']) ? 'badge-up' : 'badge-down' ?>">
              <?= !empty($net['is_active']) ? 'Attiva' : 'Disattiva' ?>
            </span>
          </td>
          <td>
            <?php if (!empty($nextScan['has_value'])): ?>
              <span title="<?= htmlspecialchars((string)$nextScan['title'], ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars((string)$nextScan['label'], ENT_QUOTES, 'UTF-8') ?></span>
            <?php else: ?>
              <span class="muted"><?= htmlspecialchars((string)$nextScan['label'], ENT_QUOTES, 'UTF-8') ?></span>
            <?php endif; ?>
          </td>
          <td class="muted"><?= htmlspecialchars($createdDisplay, ENT_QUOTES, 'UTF-8') ?></td>
          <td class="muted"><?= htmlspecialchars((string)($net['description'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></td>
          <?php if ($canWriteNetworks): ?>
            <td>
              <div class="action-group">
                <button type="button" class="btn btn-sm"
                        data-open-modal="modal-edit-network"
                        data-edit-network
                        data-network-id="<?= $nid ?>"
                        data-network-name="<?= $esc((string)($net['name'] ?? '')) ?>"
                        data-network-cidr="<?= $esc((string)($net['cidr'] ?? '')) ?>"
                        data-network-description="<?= $esc((string)($net['description'] ?? '')) ?>"
                        data-network-site="<?= isset($net['site_id']) && $net['site_id'] !== null ? (int)$net['site_id'] : '' ?>"
                        data-network-vlan="<?= isset($net['vlan_id']) && $net['vlan_id'] !== null ? (int)$net['vlan_id'] : '' ?>"
                        data-network-criticality="<?= $esc((string)($net['default_criticality'] ?? 'normal')) ?>"
                        data-network-active="<?= !empty($net['is_active']) ? '1' : '0' ?>"
                        title="<?= $esc($t('Modifica')) ?>" aria-label="<?= $esc($t('Modifica')) ?>">
                  <i class="fa-solid fa-pen" aria-hidden="true"></i>
                </button>
                <form method="post" class="inline-form"
                      data-confirm="<?= $esc($t("Eliminare la rete '{name}'?", ['name' => (string)($net['name'] ?? '')])) ?>">
                  <input type="hidden" name="network_action" value="delete_network">
                  <input type="hidden" name="network_id" value="<?= $nid ?>">
                  <input type="hidden" name="network_name" value="<?= $esc((string)($net['name'] ?? '')) ?>">
                  <button type="submit" class="btn btn-sm btn-danger"
                          title="<?= $esc($t('Elimina')) ?>" aria-label="<?= $esc($t('Elimina')) ?>">
                    <i class="fa-solid fa-trash" aria-hidden="true"></i>
                  </button>
                </form>
              </div>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      <?php if (!$networks): ?>
        <tr><td colspan="<?= $canWriteNetworks ? 8 : 7 ?>" class="muted">Nessuna rete configurata.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

<div class="card">
  <h2>Storico Scansioni e Risultati</h2>
  <table>
    <thead>
      <tr>
        <th>Job</th>
        <th>Agente</th>
        <th>Target</th>
        <th>Modalità</th>
        <th>Stato</th>
        <th>Dettagli</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($scans as $sc): ?>
        <?php
          $jid = (int)($sc['id'] ?? 0);
          $agName = (string)($sc['agent_name'] ?? '-');
          $st = (string)($sc['status'] ?? 'queued');
          $badgeClass = $st === 'completed' ? 'badge-up' : ($st === 'failed' ? 'badge-down' : '');
        ?>
        <tr>
          <td><code>#<?= $jid ?></code></td>
          <td><code><?= htmlspecialchars($agName, ENT_QUOTES, 'UTF-8') ?></code></td>
          <td><code><?= htmlspecialchars((string)($sc['targets'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></td>
          <td><?= htmlspecialchars((string)($sc['scan_type'] ?? '') . ' / ' . (string)($sc['scan_mode'] ?? ''), ENT_QUOTES, 'UTF-8') ?></td>
          <td><span class="badge <?= $badgeClass ?>"><?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?></span></td>
          <td>
            <button type="button" class="btn btn-sm" data-scan-detail data-scan-id="<?= $jid ?>">
              <i class="fa-solid fa-eye" aria-hidden="true"></i> Dettagli
            </button>
          </td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$scans): ?>
        <tr><td colspan="6" class="muted">Nessun job di scansione presente.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
  <div class="pagination">
    <span class="muted">
      <?= $esc($t('Pagina {page} di {pages} — {total} scansioni', [
          'page' => $scansPage,
          'pages' => $scansTotalPages,
          'total' => $scansTotal,
      ])) ?>
    </span>
    <?php if ($scansPage > 1): ?>
      <a class="btn btn-sm" href="<?= $esc($scansPageUrl($scansPage - 1)) ?>">‹ <?= $esc($t('Prec')) ?></a>
    <?php endif; ?>
    <?php $startScanPage = max(1, $scansPage - 2); $endScanPage = min($scansTotalPages, $scansPage + 2); ?>
    <?php for ($p = $startScanPage; $p <= $endScanPage; $p++): ?>
      <a class="btn btn-sm <?= $p === $scansPage ? 'btn-primary' : '' ?>"
         href="<?= $esc($scansPageUrl($p)) ?>"
         <?= $p === $scansPage ? 'aria-current="page"' : '' ?>><?= $p ?></a>
    <?php endfor; ?>
    <?php if ($scansPage < $scansTotalPages): ?>
      <a class="btn btn-sm" href="<?= $esc($scansPageUrl($scansPage + 1)) ?>"><?= $esc($t('Succ')) ?> ›</a>
    <?php endif; ?>
  </div>
</div>

<?php
  $scanTitlePrefix = \Nidan\I18n\LangTools::t('Dettaglio Scansione');
  $scanLabelAgent = \Nidan\I18n\LangTools::t('Agente esecutore:');
  $scanLabelStatus = \Nidan\I18n\LangTools::t('Stato:');
  $scanLabelEmpty = \Nidan\I18n\LangTools::t('Nessun risultato disponibile.');
  $scanLabelError = \Nidan\I18n\LangTools::t('Errore caricamento dettagli scansione');
  $scanLabelNetworkError = \Nidan\I18n\LangTools::t('Errore di comunicazione con il server.');
  $scanLabelLoading = \Nidan\I18n\LangTools::t('Caricamento dettagli scansione...');
?>
<dialog id="modal-scan-detail" class="modal" aria-labelledby="modal-scan-detail-title"
        data-title-prefix="<?= htmlspecialchars($scanTitlePrefix, ENT_QUOTES, 'UTF-8') ?>"
        data-label-agent="<?= htmlspecialchars($scanLabelAgent, ENT_QUOTES, 'UTF-8') ?>"
        data-label-status="<?= htmlspecialchars($scanLabelStatus, ENT_QUOTES, 'UTF-8') ?>"
        data-label-empty="<?= htmlspecialchars($scanLabelEmpty, ENT_QUOTES, 'UTF-8') ?>"
        data-label-error="<?= htmlspecialchars($scanLabelError, ENT_QUOTES, 'UTF-8') ?>"
        data-label-network-error="<?= htmlspecialchars($scanLabelNetworkError, ENT_QUOTES, 'UTF-8') ?>">
  <div class="modal-header">
    <h3 id="modal-scan-detail-title"><?= htmlspecialchars($scanTitlePrefix, ENT_QUOTES, 'UTF-8') ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <div class="modal-body">
    <p id="scanDetailMeta" class="muted" hidden></p>
    <div id="scanDetailError" class="alert alert-err" hidden></div>
    <p id="scanDetailLoading" class="muted"><?= htmlspecialchars($scanLabelLoading, ENT_QUOTES, 'UTF-8') ?></p>
    <p id="scanDetailEmpty" class="muted" hidden><?= htmlspecialchars($scanLabelEmpty, ENT_QUOTES, 'UTF-8') ?></p>
    <pre id="scanDetailPayloadWrap" hidden><code id="scanDetailPayload"></code></pre>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Chiudi</button>
    </div>
  </div>
</dialog>

</div>
<script src="/js/modals.js" defer></script>
<script src="/js/networks.js" defer></script>
