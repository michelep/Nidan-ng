<?php
/**
 * Vista di gestione dei webhook di notifica eventi di Nidan-ng.
 *
 * Consente di creare, attivare/disattivare ed eliminare endpoint webhook,
 * scegliendo a quali tipi di evento sottoscriversi.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteWebhooks = !empty($perms['webhooks']['write']) || !empty($myAcl['is_admin']);

$hookSuccess = null;
$hookError = null;
$activeModal = null;

$typesRes = $api->request('GET', 'events/types');
$eventTypes = (!empty($typesRes['ok']) && is_array($typesRes['data'])) ? $typesRes['data'] : [];
$eventLabels = [];
foreach ($eventTypes as $et) {
    $eventLabels[(string)($et['key'] ?? '')] = (string)($et['label'] ?? $et['key'] ?? '');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $canWriteWebhooks) {
    $hookAction = (string)($_POST['hook_action'] ?? '');

    if ($hookAction === 'create_webhook') {
        $name = trim((string)($_POST['name'] ?? ''));
        $url = trim((string)($_POST['url'] ?? ''));
        $secret = trim((string)($_POST['secret'] ?? ''));
        $selectedTypes = array_map('strval', (array)($_POST['event_types'] ?? []));
        $isActive = isset($_POST['is_active']);

        if ($name === '' || $url === '') {
            $hookError = 'Nome e URL del webhook sono obbligatori.';
            $activeModal = 'modal-new-webhook';
        } else {
            $res = $api->request('POST', 'webhooks', [
                'name' => $name,
                'url' => $url,
                'secret' => $secret !== '' ? $secret : null,
                'event_types' => $selectedTypes,
                'is_active' => $isActive,
            ]);
            if (!empty($res['ok'])) {
                $hookSuccess = "Webhook '{$name}' creato.";
            } else {
                $hookError = 'Errore creazione webhook: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-webhook';
            }
        }
    } elseif ($hookAction === 'toggle_webhook') {
        $hookId = (int)($_POST['webhook_id'] ?? 0);
        $targetActive = ((string)($_POST['target_active'] ?? '0')) === '1';
        if ($hookId > 0) {
            $res = $api->request('PATCH', "webhooks/{$hookId}", ['is_active' => $targetActive]);
            if (!empty($res['ok'])) {
                $hookSuccess = $targetActive ? 'Webhook attivato.' : 'Webhook disattivato.';
            } else {
                $hookError = 'Errore aggiornamento webhook: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($hookAction === 'delete_webhook') {
        $hookId = (int)($_POST['webhook_id'] ?? 0);
        if ($hookId > 0) {
            $res = $api->request('DELETE', "webhooks/{$hookId}");
            if (!empty($res['ok'])) {
                $hookSuccess = 'Webhook eliminato.';
            } else {
                $hookError = 'Errore eliminazione webhook: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    }
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && !$canWriteWebhooks) {
    $hookError = 'Non hai i permessi di scrittura sui webhook.';
}

$hooksRes = $api->request('GET', 'webhooks');
$webhooks = (!empty($hooksRes['ok']) && is_array($hooksRes['data'])) ? $hooksRes['data'] : [];
?>
<div id="webhooksPage" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>">

<?php if ($hookSuccess !== null): ?>
  <div class="alert alert-ok"><?= htmlspecialchars($hookSuccess, ENT_QUOTES, 'UTF-8') ?></div>
<?php endif; ?>
<?php if ($hookError !== null): ?>
  <div class="alert alert-err"><?= htmlspecialchars($hookError, ENT_QUOTES, 'UTF-8') ?></div>
<?php endif; ?>

<?php if ($canWriteWebhooks): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-webhook">Aggiungi nuovo webhook</button>
</div>

<dialog id="modal-new-webhook" class="modal" aria-labelledby="modal-new-webhook-title">
  <div class="modal-header">
    <h3 id="modal-new-webhook-title">Nuovo Webhook</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body" autocomplete="off">
    <input type="hidden" name="hook_action" value="create_webhook">
    <p class="muted">Se non selezioni alcun tipo di evento, il webhook riceverà tutti gli eventi.</p>
    <div class="grid-2">
      <label>Nome
        <input type="text" name="name" required placeholder="es. Teams SOC">
      </label>
      <label>URL endpoint
        <input type="url" name="url" required placeholder="https://example.com/hooks/nidan">
      </label>
      <label>Secret (opzionale, firma HMAC-SHA256)
        <input type="text" name="secret" placeholder="secret condiviso">
      </label>
      <label class="checkbox-inline form-submit-end">
        <input type="checkbox" name="is_active" value="1" checked class="checkbox-auto">
        <span>Attivo</span>
      </label>
    </div>
    <div class="card" style="margin-top:6px;">
      <strong style="display:block; margin-bottom:8px;">Eventi sottoscritti</strong>
      <div class="grid-2">
        <?php foreach ($eventTypes as $et): ?>
          <label class="checkbox-inline">
            <input type="checkbox" name="event_types[]" value="<?= htmlspecialchars((string)($et['key'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" class="checkbox-auto">
            <span><?= htmlspecialchars((string)($et['label'] ?? $et['key'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
          </label>
        <?php endforeach; ?>
      </div>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Crea Webhook</button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2>Webhook Configurati</h2>
  <table>
    <thead>
      <tr>
        <th>Nome</th>
        <th>URL</th>
        <th>Eventi</th>
        <th>Stato</th>
        <th>Ultima consegna</th>
        <?php if ($canWriteWebhooks): ?><th>Azioni</th><?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($webhooks as $wh): ?>
        <?php
          $whId = (int)($wh['id'] ?? 0);
          $whActive = !empty($wh['is_active']);
          $subscribeAll = !empty($wh['subscribes_all']);
          $subscribed = (array)($wh['event_types'] ?? []);
          $eventText = $subscribeAll
              ? 'Tutti gli eventi'
              : implode(', ', array_map(static fn ($k) => $eventLabels[(string)$k] ?? (string)$k, $subscribed));
          $lastStatus = (string)($wh['last_status'] ?? '');
          $lastAt = (string)($wh['last_triggered_at'] ?? '');
        ?>
        <tr>
          <td><strong><?= htmlspecialchars((string)($wh['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></strong>
            <?php if (!empty($wh['has_secret'])): ?><span class="muted"> · firmato</span><?php endif; ?>
          </td>
          <td><code><?= htmlspecialchars((string)($wh['url'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></td>
          <td class="muted"><?= htmlspecialchars($eventText, ENT_QUOTES, 'UTF-8') ?></td>
          <td>
            <span class="badge <?= $whActive ? 'badge-up' : 'badge-down' ?>">
              <?= $whActive ? 'Attivo' : 'Disattivo' ?>
            </span>
          </td>
          <td class="muted">
            <?php if ($lastAt !== ''): ?>
              <?= htmlspecialchars($lastAt, ENT_QUOTES, 'UTF-8') ?><br>
              <code><?= htmlspecialchars($lastStatus !== '' ? $lastStatus : '-', ENT_QUOTES, 'UTF-8') ?></code>
            <?php else: ?>
              —
            <?php endif; ?>
          </td>
          <?php if ($canWriteWebhooks): ?>
            <td>
              <div class="action-group">
                <form method="post" class="inline-form">
                  <input type="hidden" name="hook_action" value="toggle_webhook">
                  <input type="hidden" name="webhook_id" value="<?= $whId ?>">
                  <input type="hidden" name="target_active" value="<?= $whActive ? '0' : '1' ?>">
                  <button type="submit" class="btn btn-sm"><?= $whActive ? 'Disattiva' : 'Attiva' ?></button>
                </form>
                <form method="post" class="inline-form">
                  <input type="hidden" name="hook_action" value="delete_webhook">
                  <input type="hidden" name="webhook_id" value="<?= $whId ?>">
                  <button type="submit" class="btn btn-sm btn-danger">Elimina</button>
                </form>
              </div>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      <?php if (!$webhooks): ?>
        <tr>
          <td colspan="<?= $canWriteWebhooks ? 6 : 5 ?>" class="muted">Nessun webhook configurato.</td>
        </tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

</div>
<script src="/js/modals.js" defer></script>
