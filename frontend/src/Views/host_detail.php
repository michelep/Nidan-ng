<?php
/**
 * Vista di dettaglio di un nodo di rete di Nidan-ng.
 *
 * Mostra porte, storico, tecnologie, vulnerabilità e assegnazioni del nodo e consente
 * di aggiungere tag, assegnare un referente e aggiornare lo stato delle vulnerabilità.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteHosts = !empty($perms['hosts']['write']) || !empty($myAcl['is_admin']);
$canWriteVulns = !empty($perms['vulnerabilities']['write']) || !empty($myAcl['is_admin']);

$criticalityLabels = [
    'critical' => 'Critico',
    'important' => 'Importante',
    'relevant' => 'Rilevante',
    'normal' => 'Normale',
    'negligible' => 'Trascurabile',
];

$riskLevelLabels = [
    'critical' => 'Critico',
    'danger' => 'Pericolo',
    'warning' => 'Attenzione',
    'normal' => 'Normale',
];

$hostId = (int)($_GET['id'] ?? 0);
$activeModal = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $hostId > 0) {
    $action = (string)($_POST['action'] ?? '');

    if ($action === 'create_tag_and_attach') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $tagName = trim((string)($_POST['tag_name'] ?? ''));
            if ($tagName === '') {
                $flashError = 'Il nome del tag è obbligatorio.';
                $activeModal = 'modal-edit-host';
            } else {
                $res = $api->request('POST', "hosts/{$hostId}/tags", ['tag_name' => $tagName]);
                if (!empty($res['ok'])) {
                    $flashSuccess = "Tag '{$tagName}' associato al nodo.";
                } else {
                    $flashError = 'Errore associazione tag: ' . (string)($res['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-edit-host';
                }
            }
        }
    } elseif ($action === 'detach_tag') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $tagId = (int)($_POST['tag_id'] ?? 0);
            if ($tagId <= 0) {
                $flashError = 'ID tag non valido.';
                $activeModal = 'modal-edit-host';
            } else {
                $res = $api->request('DELETE', "hosts/{$hostId}/tags/{$tagId}");
                if (!empty($res['ok'])) {
                    $flashSuccess = 'Tag rimosso dal nodo.';
                } else {
                    $flashError = 'Errore rimozione tag: ' . (string)($res['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-edit-host';
                }
            }
        }
    } elseif ($action === 'add_note') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $noteText = trim((string)($_POST['note'] ?? ''));
            if ($noteText === '') {
                $flashError = 'Il testo della nota è obbligatorio.';
                $activeModal = 'modal-add-note';
            } else {
                $res = $api->request('POST', "hosts/{$hostId}/notes", ['note' => $noteText]);
                if (!empty($res['ok'])) {
                    $flashSuccess = 'Nota aggiunta al nodo.';
                } else {
                    $flashError = 'Errore aggiunta nota: ' . (string)($res['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-add-note';
                }
            }
        }
    } elseif ($action === 'assign_host') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $kind = (string)($_POST['assignment_kind'] ?? 'contact');
            $responsibility = (string)($_POST['responsibility'] ?? 'assignee');
            $notes = trim((string)($_POST['notes'] ?? ''));
            $contactId = (int)($_POST['contact_id'] ?? 0);
            $groupId = (int)($_POST['group_id'] ?? 0);
            $userId = (int)($_POST['user_id'] ?? 0);

            $body = [
                'assignment_kind' => $kind,
                'responsibility' => $responsibility,
                'notes' => $notes !== '' ? $notes : null,
            ];

            $valid = true;
            if ($kind === 'contact') {
                $valid = $contactId > 0;
                $body['contact_id'] = $contactId > 0 ? $contactId : null;
            } elseif ($kind === 'group') {
                $valid = $groupId > 0;
                $body['group_id'] = $groupId > 0 ? $groupId : null;
            } elseif ($kind === 'user') {
                $valid = $userId > 0;
                $body['user_id'] = $userId > 0 ? $userId : null;
            } else {
                $valid = false;
            }

            if (!$valid) {
                $flashError = 'Specifica un ID valido per il tipo di assegnazione selezionato.';
                $activeModal = 'modal-assign-contact';
            } else {
                $res = $api->request('POST', "hosts/{$hostId}/assignments", $body);
                if (!empty($res['ok'])) {
                    $flashSuccess = 'Assegnazione salvata.';
                } else {
                    $flashError = 'Errore salvataggio assegnazione: ' . (string)($res['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-assign-contact';
                }
            }
        }
    } elseif ($action === 'update_host_settings') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $criticality = (string)($_POST['criticality'] ?? 'normal');
            $targetEnabled = isset($_POST['vuln_scan_enabled']);
            if (!isset($criticalityLabels[$criticality])) {
                $flashError = 'Livello di rilevanza non valido.';
                $activeModal = 'modal-edit-host';
            } else {
                $resCrit = $api->request('PATCH', "hosts/{$hostId}/criticality", ['criticality' => $criticality]);
                if (empty($resCrit['ok'])) {
                    $flashError = 'Errore aggiornamento rilevanza: ' . (string)($resCrit['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-edit-host';
                } else {
                    $resVuln = $api->request('PATCH', "hosts/{$hostId}/vuln-scan", ['enabled' => $targetEnabled]);
                    if (empty($resVuln['ok'])) {
                        $flashError = 'Errore aggiornamento scansione vulnerabilità: ' . (string)($resVuln['error'] ?? 'errore sconosciuto');
                        $activeModal = 'modal-edit-host';
                    } else {
                        $flashSuccess = 'Configurazione nodo aggiornata.';
                    }
                }
            }
        }
    } elseif ($action === 'update_vuln_status') {
        if (!$canWriteVulns) {
            $flashError = 'Non hai i permessi di scrittura sulle Vulnerabilità.';
        } else {
            $hvId = (int)($_POST['hv_id'] ?? 0);
            $status = (string)($_POST['status'] ?? 'open');
            $notes = trim((string)($_POST['notes'] ?? ''));
            if ($hvId <= 0) {
                $flashError = 'ID riscontro vulnerabilità non valido.';
            } else {
                $body = ['status' => $status];
                if ($notes !== '') {
                    $body['notes'] = $notes;
                }
                $res = $api->request('PATCH', "vulnerabilities/findings/{$hvId}", $body);
                if (!empty($res['ok'])) {
                    $flashSuccess = 'Stato vulnerabilità aggiornato.';
                } else {
                    $flashError = 'Errore aggiornamento vulnerabilità: ' . (string)($res['error'] ?? 'errore sconosciuto');
                }
            }
        }
    }
}

$hostRes = $api->request('GET', "hosts/{$hostId}");
$host = (!empty($hostRes['ok']) && is_array($hostRes['data']) && $hostRes['data'] !== []) ? $hostRes['data'] : null;

$portsRes = $api->request('GET', "hosts/{$hostId}/ports");
$ports = (!empty($portsRes['ok']) && is_array($portsRes['data'])) ? $portsRes['data'] : [];

$historyPerPage = 10;
$historyPage = max(1, (int)($_GET['hpg'] ?? 1));
$fetchHistoryPage = function (int $page) use ($api, $hostId, $historyPerPage): array {
    $offset = ($page - 1) * $historyPerPage;
    $res = $api->request('GET', "hosts/{$hostId}/ports/history/paged?limit={$historyPerPage}&offset={$offset}");
    if (!empty($res['ok']) && is_array($res['data'])) {
        return [
            'items' => (array)($res['data']['items'] ?? []),
            'total' => (int)($res['data']['total'] ?? 0),
        ];
    }
    return ['items' => [], 'total' => 0];
};
$historyResult = $fetchHistoryPage($historyPage);
$history = $historyResult['items'];
$historyTotal = $historyResult['total'];
$historyTotalPages = max(1, (int)ceil($historyTotal / $historyPerPage));
if ($historyPage > $historyTotalPages) {
    $historyPage = $historyTotalPages;
    $historyResult = $fetchHistoryPage($historyPage);
    $history = $historyResult['items'];
    $historyTotal = $historyResult['total'];
}
$historyPageUrl = function (int $page) use ($hostId): string {
    return '?page=host_detail&id=' . $hostId . '&hpg=' . $page;
};

$vulnRes = $api->request('GET', "hosts/{$hostId}/vulnerabilities");
$vulns = (!empty($vulnRes['ok']) && is_array($vulnRes['data'])) ? $vulnRes['data'] : [];

$contactsRes = $api->request('GET', 'contacts');
$contacts = (!empty($contactsRes['ok']) && is_array($contactsRes['data'])) ? $contactsRes['data'] : [];
?>
<div id="hostDetailPage" data-host-id="<?= $hostId ?>" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>">
<?php if ($host === null): ?>
  <div class="card"><p class="alert alert-err">Nodo non trovato.</p></div>
<?php else: ?>
  <div class="card">
    <h2>Nodo: <code><?= htmlspecialchars((string)$host['ip_address'], ENT_QUOTES, 'UTF-8') ?></code></h2>
    <p>
      Hostname: <strong><?= htmlspecialchars((string)($host['hostname'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></strong> ·
      Stato: <span class="badge"><?= htmlspecialchars((string)$host['status'], ENT_QUOTES, 'UTF-8') ?></span> ·
      MAC: <code><?= htmlspecialchars((string)($host['mac_address'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></code> ·
      Fingerprint: <code><?= htmlspecialchars((string)($host['fingerprint'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></code>
    </p>
    <p>
      Ultima scansione: <strong><?= htmlspecialchars((string)($host['last_scanned_at'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></strong> ·
      Ultima attività: <strong><?= htmlspecialchars((string)($host['last_seen_at'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></strong>
    </p>
    <?php $hostTagsInitial = (array)($host['tags'] ?? []); ?>
    <div>
      Tag:
      <span id="hostTagsDisplay" data-empty-label="<?= htmlspecialchars(\Nidan\I18n\LangTools::t('nessuno'), ENT_QUOTES, 'UTF-8') ?>">
        <?php if (!$hostTagsInitial): ?>
          <span class="muted">nessuno</span>
        <?php else: ?>
          <?php foreach ($hostTagsInitial as $t): ?>
            <button type="button" class="badge tag-link" data-tag-hosts="<?= htmlspecialchars((string)($t['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars((string)($t['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></button>
          <?php endforeach; ?>
        <?php endif; ?>
      </span>
    </div>
    <?php
      $crit = (string)($host['criticality'] ?? 'normal');
      $critLabel = $criticalityLabels[$crit] ?? $crit;
    ?>
    <p style="margin-top:10px;">
      Rilevanza del Nodo: <span class="badge crit-<?= htmlspecialchars($crit, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($critLabel, ENT_QUOTES, 'UTF-8') ?></span>
    </p>
    <?php
      $risk = (string)($host['risk_level'] ?? 'normal');
      $riskLabel = $riskLevelLabels[$risk] ?? $risk;
      $vulnEnabled = !empty($host['vuln_scan_enabled']);
    ?>
    <p style="margin-top:6px;">
      Livello di rischio (nuclei):
      <span class="badge risk-<?= htmlspecialchars($risk, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($riskLabel, ENT_QUOTES, 'UTF-8') ?></span>
      · Scansione vulnerabilità:
      <span class="badge <?= $vulnEnabled ? 'badge-up' : 'badge-down' ?>"><?= $vulnEnabled ? 'Abilitata' : 'Disabilitata' ?></span>
    </p>
    <?php
      $hostMaintenance = is_array($host['maintenance'] ?? null) ? $host['maintenance'] : [];
      $hostMaintenanceWindows = is_array($hostMaintenance['windows'] ?? null) ? $hostMaintenance['windows'] : [];
      $hostInMaintenance = !empty($host['in_maintenance']) || !empty($hostMaintenance['in_maintenance']);
    ?>
    <?php if ($hostInMaintenance): ?>
      <p class="host-maintenance-row">
        <span class="badge badge-maintenance">
          <i class="fa-solid fa-wrench" aria-hidden="true"></i>
          <?= htmlspecialchars(\Nidan\I18n\LangTools::t('In maintenance'), ENT_QUOTES, 'UTF-8') ?>
        </span>
        <?php foreach ($hostMaintenanceWindows as $mw): ?>
          <?php $mwId = (int)($mw['id'] ?? 0); if ($mwId <= 0) { continue; } ?>
          <a class="badge badge-maintenance" href="?page=maintenance&amp;window_id=<?= $mwId ?>">
            <?= htmlspecialchars((string)($mw['name'] ?? ('#' . $mwId)), ENT_QUOTES, 'UTF-8') ?>
          </a>
        <?php endforeach; ?>
      </p>
    <?php endif; ?>
  </div>

  <?php if ($canWriteHosts): ?>
  <div class="toolbar-row">
    <button type="button" class="btn btn-primary" data-open-modal="modal-edit-host">Modifica</button>
    <button type="button" class="btn" data-open-modal="modal-assign-contact">Assegna Referente / Assegnatario</button>
    <button type="button" class="btn" data-open-modal="modal-add-note">Aggiungi Nota</button>
  </div>

  <dialog id="modal-edit-host" class="modal" aria-labelledby="modal-edit-host-title">
    <div class="modal-header">
      <h3 id="modal-edit-host-title">Modifica Nodo</h3>
      <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
    </div>
    <div class="modal-body">
      <form method="post">
        <input type="hidden" name="action" value="update_host_settings">
        <label>Rilevanza del Nodo
          <select name="criticality">
            <?php foreach ($criticalityLabels as $key => $label): ?>
              <option value="<?= htmlspecialchars($key, ENT_QUOTES, 'UTF-8') ?>" <?= $crit === $key ? 'selected' : '' ?>>
                <?= htmlspecialchars($label, ENT_QUOTES, 'UTF-8') ?>
              </option>
            <?php endforeach; ?>
          </select>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" name="vuln_scan_enabled" value="1" class="checkbox-auto" <?= $vulnEnabled ? 'checked' : '' ?>>
          Abilita scansione vulnerabilità (nuclei)
        </label>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal>Annulla</button>
          <button type="submit" class="btn btn-primary">Salva Modifiche</button>
        </div>
      </form>
      <hr style="border:0; border-top:1px solid var(--border-subtle); margin:18px 0;">
      <?php $hostTags = (array)($host['tags'] ?? []); ?>
      <h4 style="margin:0 0 10px;">Tag</h4>
      <div id="editHostTagsList" style="display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px;"
           data-empty-label="<?= htmlspecialchars(\Nidan\I18n\LangTools::t('Nessun tag associato.'), ENT_QUOTES, 'UTF-8') ?>"
           data-remove-label="<?= htmlspecialchars(\Nidan\I18n\LangTools::t('Rimuovi Tag'), ENT_QUOTES, 'UTF-8') ?>">
        <?php if (!$hostTags): ?>
          <span class="muted">Nessun tag associato.</span>
        <?php else: ?>
          <?php foreach ($hostTags as $tag): ?>
            <?php $tagId = (int)($tag['id'] ?? 0); ?>
            <span class="tag-chip">
              <span class="badge"><?= htmlspecialchars((string)($tag['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
              <button type="button" class="btn btn-sm" data-tag-detach data-tag-id="<?= $tagId ?>" title="Rimuovi Tag" aria-label="Rimuovi Tag">
                <i class="fa-solid fa-xmark" aria-hidden="true"></i>
              </button>
            </span>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
      <p id="editHostTagsStatus" class="muted" hidden></p>
      <h4 style="margin:0 0 10px;">Aggiungi Tag</h4>
      <form method="post" data-tag-add-form
            data-empty-label="<?= htmlspecialchars(\Nidan\I18n\LangTools::t('Il nome del tag è obbligatorio.'), ENT_QUOTES, 'UTF-8') ?>"
            data-error-label="<?= htmlspecialchars(\Nidan\I18n\LangTools::t('Errore associazione tag.'), ENT_QUOTES, 'UTF-8') ?>">
        <input type="hidden" name="action" value="create_tag_and_attach">
        <label>Nome Tag
          <input type="text" name="tag_name" placeholder="es. prod, dmz, db" required>
        </label>
        <div class="modal-actions">
          <button type="submit" class="btn">Applica Tag</button>
        </div>
      </form>
    </div>
  </dialog>

  <dialog id="modal-assign-contact" class="modal" aria-labelledby="modal-assign-contact-title">
    <div class="modal-header">
      <h3 id="modal-assign-contact-title">Assegna Referente / Assegnatario</h3>
      <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
    </div>
    <form method="post" class="modal-body">
      <input type="hidden" name="action" value="assign_host">
      <div class="grid-2">
        <label>Ruolo sul Nodo
          <select name="responsibility">
            <option value="technical">Referente Tecnico</option>
            <option value="administrative">Referente Amministrativo</option>
            <option value="assignee">Assegnatario</option>
          </select>
        </label>
        <label>Tipo Destinatario
          <select name="assignment_kind">
            <option value="contact">Referente in Anagrafica</option>
            <option value="group">Gruppo (ID)</option>
            <option value="user">Utente Sistema (ID)</option>
          </select>
        </label>
        <label>Referente in Anagrafica
          <select name="contact_id">
            <option value="">—</option>
            <?php foreach ($contacts as $c): ?>
              <option value="<?= (int)$c['id'] ?>"><?= htmlspecialchars((string)$c['last_name'] . ' ' . $c['first_name'] . ' (' . $c['tax_code'] . ')', ENT_QUOTES, 'UTF-8') ?></option>
            <?php endforeach; ?>
          </select>
        </label>
        <label>ID Gruppo <input type="number" name="group_id" min="1" placeholder="solo per tipo Gruppo"></label>
        <label>ID Utente <input type="number" name="user_id" min="1" placeholder="solo per tipo Utente"></label>
      </div>
      <label>Note <input type="text" name="notes"></label>
      <div class="modal-actions">
        <button type="button" class="btn" data-close-modal>Annulla</button>
        <button type="submit" class="btn btn-primary">Salva Assegnazione</button>
      </div>
    </form>
  </dialog>

  <dialog id="modal-add-note" class="modal" aria-labelledby="modal-add-note-title">
    <div class="modal-header">
      <h3 id="modal-add-note-title">Aggiungi Nota</h3>
      <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
    </div>
    <form method="post" class="modal-body">
      <input type="hidden" name="action" value="add_note">
      <label>Nota
        <textarea name="note" rows="5" required placeholder="Scrivi una nota sul nodo..."></textarea>
      </label>
      <div class="modal-actions">
        <button type="button" class="btn" data-close-modal>Annulla</button>
        <button type="submit" class="btn btn-primary">Salva Nota</button>
      </div>
    </form>
  </dialog>
  <?php endif; ?>

  <?php $hostNotes = (array)($host['notes'] ?? []); ?>
  <div class="card">
    <h3>Note del Nodo</h3>
    <?php if (!$hostNotes): ?>
      <p class="muted">Nessuna nota registrata per questo nodo.</p>
    <?php else: ?>
      <?php foreach ($hostNotes as $hn): ?>
        <?php
          $hnTsRaw = (string)($hn['created_at'] ?? '');
          $hnTs = $hnTsRaw !== '' ? str_replace('T', ' ', substr($hnTsRaw, 0, 19)) : '-';
        ?>
        <div style="padding:8px 0; border-bottom:1px solid var(--border-subtle);">
          <div class="muted" style="font-size:0.85rem;">
            <?= htmlspecialchars($hnTs, ENT_QUOTES, 'UTF-8') ?> ·
            <?= htmlspecialchars((string)($hn['author_name'] ?? '-'), ENT_QUOTES, 'UTF-8') ?>
          </div>
          <div><?= nl2br(htmlspecialchars((string)($hn['note'] ?? ''), ENT_QUOTES, 'UTF-8')) ?></div>
        </div>
      <?php endforeach; ?>
    <?php endif; ?>
  </div>

  <div class="card">
    <h3><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Porte & Daemon Rilevati'), ENT_QUOTES, 'UTF-8') ?></h3>
    <?php
      $portDiagnosticText = static function (array $port): string {
          $codes = is_array($port['fingerprint_diagnostic']['codes'] ?? null)
              ? $port['fingerprint_diagnostic']['codes']
              : [];
          $labels = [];
          foreach ($codes as $code) {
              $label = match ((string)$code) {
                  'port_service_mismatch' => \Nidan\I18n\LangTools::t('Il servizio/daemon non corrisponde alla porta tipica'),
                  'dns_proxy_possible' => \Nidan\I18n\LangTools::t('Possibile NAT/redirect o DNS proxy'),
                  'host_fingerprint_conflict' => \Nidan\I18n\LangTools::t('Fingerprint in conflitto con il contesto dell\'host'),
                  default => (string)$code,
              };
              if ($label !== '' && !in_array($label, $labels, true)) {
                  $labels[] = $label;
              }
          }
          return implode(' · ', $labels);
      };
    ?>
    <div class="ports-table-wrap">
      <table class="ports-table">
        <thead>
          <tr>
            <th><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Porta'), ENT_QUOTES, 'UTF-8') ?></th>
            <th><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Stato'), ENT_QUOTES, 'UTF-8') ?></th>
            <th><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Servizio'), ENT_QUOTES, 'UTF-8') ?></th>
            <th><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Daemon & Versione'), ENT_QUOTES, 'UTF-8') ?></th>
            <th><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Banner'), ENT_QUOTES, 'UTF-8') ?></th>
          </tr>
        </thead>
        <tbody>
          <?php foreach ($ports as $p): ?>
            <?php
              $portState = (string)($p['state'] ?? 'open');
              $portStateLabel = $portState === 'open_filtered' ? 'open|filtered' : $portState;
              $portStateClass = $portState === 'open' ? 'badge-up' : ($portState === 'closed' ? 'badge-down' : '');
              $portService = (string)($p['service_name'] ?? '');
              $portDaemon = trim((string)($p['daemon_name'] ?? '') . ' ' . (string)($p['daemon_version'] ?? ''));
              $bannerRaw = preg_replace('/[\x00-\x1F\x7F]/', ' ', (string)($p['banner_raw'] ?? '')) ?? '';
              $bannerRaw = preg_replace('/\s+/', ' ', $bannerRaw) ?? $bannerRaw;
              $bannerKind = (string)($p['banner_kind'] ?? ($bannerRaw !== '' ? 'text' : 'none'));
              $bannerPreview = (string)($p['banner_preview'] ?? mb_substr(trim($bannerRaw), 0, 180));
              $bannerHex = (string)($p['banner_hex_preview'] ?? '');
              $bannerSize = $p['banner_binary_size'] ?? null;
              $bannerTruncated = !empty($p['banner_truncated']);
              $diagText = $portDiagnosticText($p);
            ?>
            <tr>
              <td><code><?= htmlspecialchars(strtoupper((string)($p['protocol'] ?? '')) . '/' . (int)($p['port_number'] ?? 0), ENT_QUOTES, 'UTF-8') ?></code></td>
              <td>
                <span class="badge <?= $portStateClass ?>"><?= htmlspecialchars($portStateLabel, ENT_QUOTES, 'UTF-8') ?></span>
              </td>
              <td>
                <?= $portService !== '' ? htmlspecialchars($portService, ENT_QUOTES, 'UTF-8') : '<span class="muted">—</span>' ?>
                <?php if ($diagText !== ''): ?>
                  <span class="badge fingerprint-warning"
                        title="<?= htmlspecialchars($diagText, ENT_QUOTES, 'UTF-8') ?>"
                        aria-label="<?= htmlspecialchars(\Nidan\I18n\LangTools::t('Fingerprint sospetto') . ': ' . $diagText, ENT_QUOTES, 'UTF-8') ?>">
                    <i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i>
                    <?= htmlspecialchars(\Nidan\I18n\LangTools::t('Fingerprint sospetto'), ENT_QUOTES, 'UTF-8') ?>
                  </span>
                <?php endif; ?>
              </td>
              <td><?= $portDaemon !== '' ? htmlspecialchars($portDaemon, ENT_QUOTES, 'UTF-8') : '<span class="muted">—</span>' ?></td>
              <td>
                <?php if ($bannerKind === 'none' || ($bannerKind !== 'binary' && $bannerRaw === '')): ?>
                  <span class="muted">—</span>
                <?php elseif ($bannerKind === 'binary'): ?>
                  <details class="banner-details">
                    <summary>
                      <span class="badge banner-badge banner-binary"><?= htmlspecialchars(\Nidan\I18n\LangTools::t('payload binario'), ENT_QUOTES, 'UTF-8') ?></span>
                      <?php if ($bannerSize !== null): ?><span class="muted">(<?= (int)$bannerSize ?> B)</span><?php endif; ?>
                    </summary>
                    <div class="banner-expand">
                      <div class="muted"><?= htmlspecialchars(\Nidan\I18n\LangTools::t('estratto hex (troncato)'), ENT_QUOTES, 'UTF-8') ?></div>
                      <pre class="banner-pre"><?= htmlspecialchars($bannerHex !== '' ? $bannerHex : '—', ENT_QUOTES, 'UTF-8') ?></pre>
                    </div>
                  </details>
                <?php else: ?>
                  <details class="banner-details">
                    <summary>
                      <span class="badge banner-badge"><?= htmlspecialchars(\Nidan\I18n\LangTools::t('risposta grezza'), ENT_QUOTES, 'UTF-8') ?></span>
                      <code class="banner-preview"><?= htmlspecialchars($bannerPreview, ENT_QUOTES, 'UTF-8') ?></code>
                    </summary>
                    <div class="banner-expand">
                      <div class="muted">
                        <?= htmlspecialchars(\Nidan\I18n\LangTools::t('estratto testuale (troncato)'), ENT_QUOTES, 'UTF-8') ?>
                        <?php if ($bannerTruncated): ?> · <?= htmlspecialchars(\Nidan\I18n\LangTools::t('troncato'), ENT_QUOTES, 'UTF-8') ?><?php endif; ?>
                      </div>
                      <pre class="banner-pre"><?= htmlspecialchars($bannerRaw, ENT_QUOTES, 'UTF-8') ?></pre>
                    </div>
                  </details>
                <?php endif; ?>
              </td>
            </tr>
          <?php endforeach; ?>
          <?php if (!$ports): ?><tr><td colspan="5" class="muted"><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Nessuna porta rilevata.'), ENT_QUOTES, 'UTF-8') ?></td></tr><?php endif; ?>
        </tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h3>Vulnerabilità del Nodo</h3>
    <table>
      <thead><tr><th>CVE</th><th>Titolo</th><th>Severità</th><th>Stato</th><?php if ($canWriteVulns): ?><th>Aggiorna</th><?php endif; ?></tr></thead>
      <tbody>
        <?php foreach ($vulns as $v): ?>
          <tr>
            <td><code><?= htmlspecialchars((string)($v['cve_id'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></code></td>
            <td><?= htmlspecialchars((string)$v['title'], ENT_QUOTES, 'UTF-8') ?><br><span class="muted"><?= htmlspecialchars((string)($v['evidence'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span></td>
            <td><?= htmlspecialchars((string)$v['severity'], ENT_QUOTES, 'UTF-8') ?></td>
            <td><?= htmlspecialchars((string)$v['status'], ENT_QUOTES, 'UTF-8') ?></td>
            <?php if ($canWriteVulns): ?>
              <td>
                <form method="post" style="display:flex; gap:6px;">
                  <input type="hidden" name="action" value="update_vuln_status">
                  <input type="hidden" name="hv_id" value="<?= (int)$v['id'] ?>">
                  <select name="status" style="width:auto;">
                    <?php foreach (['open', 'mitigated', 'accepted_risk', 'false_positive', 'closed'] as $stOpt): ?>
                      <option value="<?= $stOpt ?>" <?= ($v['status'] ?? '') === $stOpt ? 'selected' : '' ?>><?= $stOpt ?></option>
                    <?php endforeach; ?>
                  </select>
                  <input type="text" name="notes" placeholder="note" style="width:120px;">
                  <button type="submit" class="btn btn-sm">Salva</button>
                </form>
              </td>
            <?php endif; ?>
          </tr>
        <?php endforeach; ?>
        <?php if (!$vulns): ?><tr><td colspan="<?= $canWriteVulns ? 5 : 4 ?>" class="muted">Nessuna vulnerabilità rilevata.</td></tr><?php endif; ?>
      </tbody>
    </table>
  </div>

  <?php $nucleiScans = (array)($host['nuclei_scans'] ?? []); ?>
  <div class="card">
    <h3>Storico Scansioni Vulnerabilità (nuclei)</h3>
    <?php if (!$nucleiScans): ?>
      <p class="muted">Nessuna scansione nuclei registrata per questo nodo.</p>
    <?php else: ?>
      <table>
        <thead><tr><th>Data / Ora</th><th>Livello</th><th>Findings</th><th>Dettagli</th></tr></thead>
        <tbody>
          <?php foreach ($nucleiScans as $scan): ?>
            <?php
              $scanTsRaw = (string)($scan['created_at'] ?? '');
              $scanTs = $scanTsRaw !== '' ? str_replace('T', ' ', substr($scanTsRaw, 0, 19)) : '-';
              $scanRisk = (string)($scan['risk_level'] ?? 'normal');
              $scanFindings = (array)($scan['findings_json'] ?? []);
            ?>
            <tr>
              <td class="muted"><?= htmlspecialchars($scanTs, ENT_QUOTES, 'UTF-8') ?></td>
              <td>
                <span class="badge risk-<?= htmlspecialchars($scanRisk, ENT_QUOTES, 'UTF-8') ?>">
                  <?= htmlspecialchars($riskLevelLabels[$scanRisk] ?? $scanRisk, ENT_QUOTES, 'UTF-8') ?>
                </span>
              </td>
              <td>
                Totale: <?= (int)($scan['findings_count'] ?? 0) ?><br>
                <span class="muted">
                  C: <?= (int)($scan['critical_count'] ?? 0) ?> ·
                  H: <?= (int)($scan['high_count'] ?? 0) ?> ·
                  M: <?= (int)($scan['medium_count'] ?? 0) ?> ·
                  L: <?= (int)($scan['low_count'] ?? 0) ?> ·
                  I: <?= (int)($scan['info_count'] ?? 0) ?>
                </span>
              </td>
              <td>
                <?php if (!$scanFindings): ?>
                  <span class="muted">Nessun finding</span>
                <?php else: ?>
                  <details>
                    <summary><?= count($scanFindings) ?> findings</summary>
                    <ul style="margin:6px 0 0; padding-left:18px;">
                      <?php foreach ($scanFindings as $finding): ?>
                        <li>
                          <strong><?= htmlspecialchars((string)($finding['name'] ?? $finding['template_id'] ?? ''), ENT_QUOTES, 'UTF-8') ?></strong>
                          <span class="badge"><?= htmlspecialchars((string)($finding['severity'] ?? 'info'), ENT_QUOTES, 'UTF-8') ?></span>
                          <?php if (!empty($finding['matched_at'])): ?>
                            <br><code><?= htmlspecialchars((string)$finding['matched_at'], ENT_QUOTES, 'UTF-8') ?></code>
                          <?php endif; ?>
                        </li>
                      <?php endforeach; ?>
                    </ul>
                  </details>
                <?php endif; ?>
              </td>
            </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    <?php endif; ?>
  </div>

  <div class="card">
    <h3>Storico Porte</h3>
    <table>
      <thead><tr><th>Data/Ora</th><th>Porta</th><th>Evento</th><th>Stato</th><th>Daemon</th></tr></thead>
      <tbody>
        <?php foreach ($history as $hItem): ?>
          <tr>
            <td><?= htmlspecialchars((string)$hItem['observed_at'], ENT_QUOTES, 'UTF-8') ?></td>
            <td><code><?= htmlspecialchars(strtoupper((string)$hItem['protocol']) . '/' . (int)$hItem['port_number'], ENT_QUOTES, 'UTF-8') ?></code></td>
            <td><?= htmlspecialchars((string)$hItem['event_type'], ENT_QUOTES, 'UTF-8') ?></td>
            <td><?= htmlspecialchars((string)$hItem['state'], ENT_QUOTES, 'UTF-8') ?></td>
            <td><?= htmlspecialchars((string)(($hItem['daemon_name'] ?? '-') . ' ' . ($hItem['daemon_version'] ?? '')), ENT_QUOTES, 'UTF-8') ?></td>
          </tr>
        <?php endforeach; ?>
        <?php if (!$history): ?><tr><td colspan="5" class="muted">Nessun evento registrato.</td></tr><?php endif; ?>
      </tbody>
    </table>
    <div class="pagination">
      <span class="muted">Pagina <?= $historyPage ?> di <?= $historyTotalPages ?> — <?= $historyTotal ?> eventi</span>
      <?php if ($historyPage > 1): ?>
        <a class="btn btn-sm" href="<?= htmlspecialchars($historyPageUrl($historyPage - 1), ENT_QUOTES, 'UTF-8') ?>">‹ Prec</a>
      <?php endif; ?>
      <?php $startPage = max(1, $historyPage - 2); $endPage = min($historyTotalPages, $historyPage + 2); ?>
      <?php for ($p = $startPage; $p <= $endPage; $p++): ?>
        <a class="btn btn-sm <?= $p === $historyPage ? 'btn-primary' : '' ?>" href="<?= htmlspecialchars($historyPageUrl($p), ENT_QUOTES, 'UTF-8') ?>"><?= $p ?></a>
      <?php endfor; ?>
      <?php if ($historyPage < $historyTotalPages): ?>
        <a class="btn btn-sm" href="<?= htmlspecialchars($historyPageUrl($historyPage + 1), ENT_QUOTES, 'UTF-8') ?>">Succ ›</a>
      <?php endif; ?>
    </div>
  </div>

  <?php
    $esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
    $tagHostsTitle = \Nidan\I18n\LangTools::t('Nodi con tag');
    $tagHostsLoading = \Nidan\I18n\LangTools::t('Caricamento nodi...');
    $tagHostsEmpty = \Nidan\I18n\LangTools::t('Nessun nodo con questo tag.');
    $tagHostsError = \Nidan\I18n\LangTools::t('Errore caricamento nodi.');
    $tagHostsNetworkError = \Nidan\I18n\LangTools::t('Errore di comunicazione con il server.');
  ?>
  <dialog id="modal-tag-hosts" class="modal" aria-labelledby="modal-tag-hosts-title"
          data-label-loading="<?= $esc($tagHostsLoading) ?>"
          data-label-empty="<?= $esc($tagHostsEmpty) ?>"
          data-label-error="<?= $esc($tagHostsError) ?>"
          data-label-network-error="<?= $esc($tagHostsNetworkError) ?>">
    <div class="modal-header">
      <h3 id="modal-tag-hosts-title"><?= $esc($tagHostsTitle) ?> <span id="tagHostsTagName"></span></h3>
      <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
    </div>
    <div class="modal-body">
      <p id="tagHostsLoading" class="muted"><?= $esc($tagHostsLoading) ?></p>
      <div id="tagHostsError" class="alert alert-err" hidden></div>
      <p id="tagHostsEmpty" class="muted" hidden><?= $esc($tagHostsEmpty) ?></p>
      <table id="tagHostsTable" hidden>
        <thead><tr><th>IP</th><th>Hostname</th><th>Stato</th></tr></thead>
        <tbody id="tagHostsTableBody"></tbody>
      </table>
      <div class="modal-actions">
        <button type="button" class="btn" data-close-modal>Chiudi</button>
      </div>
    </div>
  </dialog>
<?php endif; ?>
</div>
<script src="/js/modals.js" defer></script>
<script src="/js/host_detail.js" defer></script>

