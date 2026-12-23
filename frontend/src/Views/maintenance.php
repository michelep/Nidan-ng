<?php
/**
 * Vista Finestre di Manutenzione (mute rules): CRUD, termine anticipato, filtri stato e overlap.
 */

declare(strict_types=1);

require_once __DIR__ . '/partials/maintenance_fields.php';

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

use Nidan\Auth\SessionAuth;

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteMaintenance = !empty($perms['maintenance']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;
$newWindow = null;
$editWindow = null;
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
$csrfToken = SessionAuth::csrfToken();

$parseUtcInput = static function (string $raw): ?string {
    $value = trim($raw);
    if ($value === '') {
        return null;
    }
    $value = str_replace(' ', 'T', $value);
    if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/', $value)) {
        return $value . ':00Z';
    }
    if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/', $value)) {
        return $value . 'Z';
    }
    return $value;
};
$toLocalInput = static function (string $raw): string {
    $value = str_replace(' ', 'T', trim($raw));
    if (preg_match('/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})/', $value, $matches)) {
        return $matches[1];
    }
    return $value;
};
$formatUtc = static function ($raw): string {
    $value = str_replace('T', ' ', trim((string)($raw ?? '')));
    return $value !== '' ? substr($value, 0, 19) . ' UTC' : '—';
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    $csrfValid = SessionAuth::verifyCsrf((string)($_POST['csrf_token'] ?? ''));

    if (!$csrfValid) {
        $flashError = $t('CSRF token non valido. Ricarica la pagina e riprova.');
    } elseif (!$canWriteMaintenance) {
        $flashError = $t('Non hai i permessi di scrittura sulle Finestre di Manutenzione.');
    } elseif ($action === 'create_window' || $action === 'update_window') {
        $windowId = (int)($_POST['window_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $reason = trim((string)($_POST['reason'] ?? ''));
        $scopeType = (string)($_POST['scope_type'] ?? 'global');
        $hostId = (int)($_POST['host_id'] ?? 0);
        $networkId = (int)($_POST['network_id'] ?? 0);
        $siteId = (int)($_POST['site_id'] ?? 0);
        $changeRequestId = (int)($_POST['change_request_id'] ?? 0);
        $startsRaw = trim((string)($_POST['starts_at'] ?? ''));
        $endsRaw = trim((string)($_POST['ends_at'] ?? ''));
        $isActive = isset($_POST['is_active']);
        $suppressNotifications = isset($_POST['suppress_notifications']);
        $suppressAck = isset($_POST['suppress_ack_actionable']);

        $scopeId = null;
        $linkedChangeId = null;
        if ($scopeType === 'host') {
            $scopeId = $hostId > 0 ? $hostId : null;
        } elseif ($scopeType === 'network') {
            $scopeId = $networkId > 0 ? $networkId : null;
        } elseif ($scopeType === 'site') {
            $scopeId = $siteId > 0 ? $siteId : null;
        } elseif ($scopeType === 'change_request') {
            $scopeId = $changeRequestId > 0 ? $changeRequestId : null;
            $linkedChangeId = $scopeId;
        }
        $prefill = [
            'id' => $windowId,
            'name' => $name,
            'reason' => $reason,
            'scope_type' => $scopeType,
            'scope_id' => $scopeId,
            'change_request_id' => $linkedChangeId,
            'starts_at' => $startsRaw,
            'ends_at' => $endsRaw,
            'is_active' => $isActive,
            'suppress_notifications' => $suppressNotifications,
            'suppress_ack_actionable' => $suppressAck,
        ];
        $startsIso = $parseUtcInput($startsRaw);
        $endsIso = $parseUtcInput($endsRaw);
        $validationError = null;
        if ($name === '') {
            $validationError = $t('Il nome della finestra è obbligatorio.');
        } elseif (!in_array($scopeType, ['global', 'host', 'network', 'site', 'change_request'], true)) {
            $validationError = $t('Perimetro non valido.');
        } elseif ($scopeType !== 'global' && ($scopeId === null || $scopeId <= 0)) {
            $validationError = $t('Seleziona il target del perimetro.');
        } elseif ($startsIso === null || $endsIso === null) {
            $validationError = $t('Data/ora di inizio e fine sono obbligatorie.');
        } elseif (strtotime($endsRaw . ' UTC') !== false && strtotime($startsRaw . ' UTC') !== false
            && strtotime($endsRaw . ' UTC') <= strtotime($startsRaw . ' UTC')) {
            $validationError = $t('La data/ora di fine deve essere successiva alla data/ora di inizio.');
        }

        if ($action === 'create_window' && $windowId <= 0) {
            $newWindow = $prefill;
        } else {
            $editWindow = $prefill;
        }

        if ($validationError !== null) {
            $flashError = $validationError;
            $activeModal = $action === 'create_window' ? 'modal-new-window' : 'modal-edit-window';
        } else {
            $body = [
                'name' => $name,
                'reason' => $reason !== '' ? $reason : null,
                'scope_type' => $scopeType,
                'scope_id' => $scopeId,
                'change_request_id' => $linkedChangeId,
                'starts_at' => $startsIso,
                'ends_at' => $endsIso,
                'is_active' => $isActive,
                'suppress_notifications' => $suppressNotifications,
                'suppress_ack_actionable' => $suppressAck,
            ];
            if ($action === 'update_window') {
                if ($windowId <= 0) {
                    $flashError = $t('ID finestra non valido.');
                    $activeModal = 'modal-edit-window';
                } else {
                    $res = $api->request('PATCH', "maintenance-windows/{$windowId}", $body);
                    if (!empty($res['ok']) && is_array($res['data'])) {
                        $flashSuccess = $t("Finestra '{name}' aggiornata.", ['name' => $name]);
                        $overlaps = is_array($res['data']['overlapping_windows'] ?? null)
                            ? $res['data']['overlapping_windows']
                            : [];
                        if ($overlaps) {
                            $names = array_map(
                                static fn(array $item): string => (string)($item['name'] ?? ('#' . (int)($item['id'] ?? 0))),
                                $overlaps
                            );
                            $flashSuccess .= ' · ' . $t('Attenzione: si sovrappone a: {names}', ['names' => implode(', ', $names)]);
                        }
                        $editWindow = null;
                    } else {
                        $flashError = $t('Errore aggiornamento finestra: {error}', [
                            'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                        ]);
                        $activeModal = 'modal-edit-window';
                    }
                }
            } else {
                $res = $api->request('POST', 'maintenance-windows', $body);
                if (!empty($res['ok']) && is_array($res['data'])) {
                    $flashSuccess = $t("Finestra '{name}' creata.", ['name' => $name]);
                    $overlaps = is_array($res['data']['overlapping_windows'] ?? null)
                        ? $res['data']['overlapping_windows']
                        : [];
                    if ($overlaps) {
                        $names = array_map(
                            static fn(array $item): string => (string)($item['name'] ?? ('#' . (int)($item['id'] ?? 0))),
                            $overlaps
                        );
                        $flashSuccess .= ' · ' . $t('Attenzione: si sovrappone a: {names}', ['names' => implode(', ', $names)]);
                    }
                    $newWindow = null;
                } else {
                    $flashError = $t('Errore creazione finestra: {error}', [
                        'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                    ]);
                    $activeModal = 'modal-new-window';
                }
            }
        }
    } elseif ($action === 'end_window') {
        $windowId = (int)($_POST['window_id'] ?? 0);
        if ($windowId <= 0) {
            $flashError = $t('ID finestra non valido.');
        } else {
            $res = $api->request('POST', "maintenance-windows/{$windowId}/end");
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Finestra terminata anticipatamente.');
            } else {
                $flashError = $t('Errore termine finestra: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($action === 'delete_window') {
        $windowId = (int)($_POST['window_id'] ?? 0);
        if ($windowId <= 0) {
            $flashError = $t('ID finestra non valido.');
        } else {
            $res = $api->request('DELETE', "maintenance-windows/{$windowId}");
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Finestra eliminata.');
            } else {
                $flashError = $t('Errore eliminazione finestra: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    }
}

$windowsRes = $api->request('GET', 'maintenance-windows?status=all');
$windows = (!empty($windowsRes['ok']) && is_array($windowsRes['data'])) ? $windowsRes['data'] : [];

$networksRes = $api->request('GET', 'networks?limit=2000');
$networks = (!empty($networksRes['ok']) && is_array($networksRes['data'])) ? $networksRes['data'] : [];
$sitesRes = $api->request('GET', 'sites');
$sites = (!empty($sitesRes['ok']) && is_array($sitesRes['data'])) ? $sitesRes['data'] : [];
$changesRes = $api->request('GET', 'changes');
$changes = (!empty($changesRes['ok']) && is_array($changesRes['data'])) ? $changesRes['data'] : [];

$statusFilter = strtolower(trim((string)($_GET['status'] ?? 'all')));
if (!in_array($statusFilter, ['all', 'active', 'upcoming', 'past'], true)) {
    $statusFilter = 'all';
}
$highlightId = (int)($_GET['window_id'] ?? 0);
$counts = ['all' => count($windows), 'active' => 0, 'upcoming' => 0, 'past' => 0];
foreach ($windows as $window) {
    $st = (string)($window['status'] ?? '');
    if ($st === 'active') {
        $counts['active']++;
    } elseif ($st === 'scheduled') {
        $counts['upcoming']++;
    } elseif (in_array($st, ['expired', 'cancelled'], true)) {
        $counts['past']++;
    }
}
$filteredWindows = array_values(array_filter($windows, static function (array $window) use ($statusFilter): bool {
    $st = (string)($window['status'] ?? '');
    if ($statusFilter === 'active') {
        return $st === 'active';
    }
    if ($statusFilter === 'upcoming') {
        return $st === 'scheduled';
    }
    if ($statusFilter === 'past') {
        return in_array($st, ['expired', 'cancelled'], true);
    }
    return true;
}));

$defaultStart = gmdate('Y-m-d\TH:i');
$defaultEnd = gmdate('Y-m-d\TH:i', time() + 3600);
$createValues = $newWindow ?? [
    'name' => '',
    'reason' => '',
    'scope_type' => 'global',
    'scope_id' => null,
    'change_request_id' => null,
    'starts_at' => $defaultStart,
    'ends_at' => $defaultEnd,
    'is_active' => true,
    'suppress_notifications' => true,
    'suppress_ack_actionable' => true,
];
$editValues = $editWindow ?? [
    'id' => 0,
    'name' => '',
    'reason' => '',
    'scope_type' => 'global',
    'scope_id' => null,
    'change_request_id' => null,
    'starts_at' => $defaultStart,
    'ends_at' => $defaultEnd,
    'is_active' => true,
    'suppress_notifications' => true,
    'suppress_ack_actionable' => true,
];
$newHostId = (int)($_GET['new_host_id'] ?? 0);
if ($newHostId > 0 && $canWriteMaintenance && $newWindow === null) {
    $createValues['scope_type'] = 'host';
    $createValues['scope_id'] = $newHostId;
    $createValues['name'] = $t('Manutenzione programmata nodo #{id}', ['id' => $newHostId]);
    $activeModal = 'modal-new-window';
}

$statusLabels = [
    'active' => $t('Attivo'),
    'scheduled' => $t('Pianificata'),
    'expired' => $t('Scaduta'),
    'cancelled' => $t('Annullata'),
];
$statusClasses = [
    'active' => 'badge-maintenance',
    'scheduled' => '',
    'expired' => 'badge-down',
    'cancelled' => 'badge-down',
];
$scopeTypeLabels = [
    'global' => $t('Globale'),
    'host' => $t('Nodo'),
    'network' => $t('Rete'),
    'site' => $t('Sito'),
    'change_request' => $t('Change Request'),
];
$filterLabels = [
    'all' => $t('Tutte'),
    'active' => $t('Attive'),
    'upcoming' => $t('Prossime'),
    'past' => $t('Passate'),
];
?>
<div id="maintenancePage" data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>"
     data-label-time-invalid="<?= $esc($t('La data/ora di fine deve essere successiva alla data/ora di inizio.')) ?>">
  <div class="card">
    <div class="section-header-between">
      <div>
        <h2 style="margin:0;"><?= $esc($t('Finestre di Manutenzione')) ?></h2>
        <p class="muted" style="margin:4px 0 0;"><?= $esc($t('Silenzia o declassa notifiche e ACK actionable durante interventi programmati.')) ?></p>
      </div>
      <?php if ($canWriteMaintenance): ?>
        <button type="button" class="btn btn-primary" data-open-modal="modal-new-window">
          <i class="fa-solid fa-plus" aria-hidden="true"></i> <?= $esc($t('Nuova Finestra')) ?>
        </button>
      <?php endif; ?>
    </div>
    <div class="mw-filter-tabs" role="group" aria-label="<?= $esc($t('Filtra per stato')) ?>">
      <?php foreach (['all', 'active', 'upcoming', 'past'] as $filterKey): ?>
        <a class="btn btn-sm <?= $statusFilter === $filterKey ? 'btn-primary' : '' ?>"
           href="?page=maintenance&amp;status=<?= $esc($filterKey) ?>"
           aria-pressed="<?= $statusFilter === $filterKey ? 'true' : 'false' ?>">
          <?= $esc($filterLabels[$filterKey]) ?> <span class="mw-count"><?= (int)($counts[$filterKey] ?? 0) ?></span>
        </a>
      <?php endforeach; ?>
    </div>
  </div>

  <div class="card">
    <h2><?= $esc($t('Finestre configurate')) ?></h2>
    <div class="mw-table-wrap">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th><?= $esc($t('Nome')) ?></th>
            <th><?= $esc($t('Perimetro')) ?></th>
            <th><?= $esc($t('Inizio / Fine (UTC)')) ?></th>
            <th><?= $esc($t('Stato')) ?></th>
            <th><?= $esc($t('Soppressione')) ?></th>
            <?php if ($canWriteMaintenance): ?><th><?= $esc($t('Azioni')) ?></th><?php endif; ?>
          </tr>
        </thead>
        <tbody>
          <?php foreach ($filteredWindows as $window): ?>
            <?php
              $wid = (int)($window['id'] ?? 0);
              $wStatus = (string)($window['status'] ?? 'scheduled');
              $wStamp = trim((string)($window['starts_at'] ?? '')) . '|' . trim((string)($window['ends_at'] ?? ''));
              $wName = (string)($window['name'] ?? '');
              $wReason = (string)($window['reason'] ?? '');
              $wScopeType = (string)($window['scope_type'] ?? 'global');
              $wScopeId = isset($window['scope_id']) && $window['scope_id'] !== null ? (int)$window['scope_id'] : null;
              $wChangeId = isset($window['change_request_id']) && $window['change_request_id'] !== null ? (int)$window['change_request_id'] : null;
              $wIsActive = !empty($window['is_active']);
              $wSuppressNotif = !empty($window['suppress_notifications']);
              $wSuppressAck = !empty($window['suppress_ack_actionable']);
              $wStartsRaw = (string)($window['starts_at'] ?? '');
              $wEndsRaw = (string)($window['ends_at'] ?? '');
              $wStartsInput = $toLocalInput($wStartsRaw);
              $wEndsInput = $toLocalInput($wEndsRaw);
            ?>
            <tr id="maintenance-window-<?= $wid ?>" class="<?= $highlightId === $wid ? 'mw-highlight' : '' ?>">
              <td><code>#<?= $wid ?></code></td>
              <td>
                <strong><?= $esc($wName) ?></strong>
                <?php if ($wReason !== ''): ?><div class="muted"><?= $esc($wReason) ?></div><?php endif; ?>
              </td>
              <td>
                <span class="badge"><?= $esc($scopeTypeLabels[$wScopeType] ?? $wScopeType) ?></span>
                <div class="muted"><?= $esc((string)($window['scope_label'] ?? 'Global')) ?></div>
                <?php if (!empty($window['change_request_code'])): ?>
                  <div class="muted">CR: <code><?= $esc((string)$window['change_request_code']) ?></code></div>
                <?php endif; ?>
              </td>
              <td class="muted">
                <?= $esc($formatUtc($wStartsRaw)) ?><br>
                <?= $esc($formatUtc($wEndsRaw)) ?>
              </td>
              <td>
                <span class="badge <?= $esc($statusClasses[$wStatus] ?? '') ?>">
                  <?= $esc($statusLabels[$wStatus] ?? $wStatus) ?>
                </span>
              </td>
              <td>
                <span class="badge <?= $wSuppressNotif ? 'badge-up' : 'badge-down' ?>"><?= $esc($t('Notifiche')) ?></span>
                <span class="badge <?= $wSuppressAck ? 'badge-up' : 'badge-down' ?>"><?= $esc($t('ACK')) ?></span>
              </td>
              <?php if ($canWriteMaintenance): ?>
                <td>
                  <div class="action-group">
                    <button type="button" class="btn btn-sm"
                            data-open-modal="modal-edit-window"
                            data-edit-window
                            data-window-id="<?= $wid ?>"
                            data-window-name="<?= $esc($wName) ?>"
                            data-window-reason="<?= $esc($wReason) ?>"
                            data-window-scope-type="<?= $esc($wScopeType) ?>"
                            data-window-scope-id="<?= $wScopeId !== null ? $wScopeId : '' ?>"
                            data-window-change-request-id="<?= $wChangeId !== null ? $wChangeId : '' ?>"
                            data-window-starts-at="<?= $esc($wStartsInput) ?>"
                            data-window-ends-at="<?= $esc($wEndsInput) ?>"
                            data-window-is-active="<?= $wIsActive ? '1' : '0' ?>"
                            data-window-suppress-notifications="<?= $wSuppressNotif ? '1' : '0' ?>"
                            data-window-suppress-ack="<?= $wSuppressAck ? '1' : '0' ?>"
                            title="<?= $esc($t('Modifica')) ?>" aria-label="<?= $esc($t('Modifica')) ?>">
                      <i class="fa-solid fa-pen" aria-hidden="true"></i>
                    </button>
                    <?php if (in_array($wStatus, ['active', 'scheduled'], true)): ?>
                      <form method="post" class="inline-form">
                        <input type="hidden" name="action" value="end_window">
                        <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
                        <input type="hidden" name="window_id" value="<?= $wid ?>">
                        <button type="submit" class="btn btn-sm"><?= $esc($t('Termina ora')) ?></button>
                      </form>
                    <?php endif; ?>
                    <form method="post" class="inline-form"
                          data-confirm="<?= $esc($t('Eliminare la finestra "{name}"?', ['name' => $wName])) ?>">
                      <input type="hidden" name="action" value="delete_window">
                      <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
                      <input type="hidden" name="window_id" value="<?= $wid ?>">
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
          <?php if (!$filteredWindows): ?>
            <tr><td colspan="<?= $canWriteMaintenance ? 7 : 6 ?>" class="muted"><?= $esc($t('Nessuna finestra di manutenzione trovata.')) ?></td></tr>
          <?php endif; ?>
        </tbody>
      </table>
    </div>
  </div>

  <?php if ($canWriteMaintenance): ?>
    <dialog id="modal-new-window" class="modal" aria-labelledby="modal-new-window-title">
      <div class="modal-header">
        <h3 id="modal-new-window-title"><?= $esc($t('Nuova Finestra di Manutenzione')) ?></h3>
        <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
      </div>
      <form method="post" class="modal-body" data-maintenance-form>
        <input type="hidden" name="action" value="create_window">
        <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
        <?php nidan_render_maintenance_fields([
            'prefix' => 'create-window',
            'networks' => $networks,
            'sites' => $sites,
            'changes' => $changes,
            'values' => $createValues,
        ]); ?>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
          <button type="submit" class="btn btn-primary"><?= $esc($t('Crea Finestra')) ?></button>
        </div>
      </form>
    </dialog>

    <dialog id="modal-edit-window" class="modal" aria-labelledby="modal-edit-window-title">
      <div class="modal-header">
        <h3 id="modal-edit-window-title"><?= $esc($t('Modifica Finestra di Manutenzione')) ?></h3>
        <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
      </div>
      <form method="post" class="modal-body" id="editWindowForm" data-maintenance-form>
        <input type="hidden" name="action" value="update_window">
        <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
        <input type="hidden" name="window_id" value="<?= (int)($editValues['id'] ?? 0) ?>" data-mw-field="window_id">
        <?php nidan_render_maintenance_fields([
            'prefix' => 'edit-window',
            'networks' => $networks,
            'sites' => $sites,
            'changes' => $changes,
            'values' => $editValues,
        ]); ?>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
          <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Modifiche')) ?></button>
        </div>
      </form>
    </dialog>
  <?php endif; ?>
</div>
<script src="/js/modals.js" defer></script>
<script src="/js/maintenance.js" defer></script>
