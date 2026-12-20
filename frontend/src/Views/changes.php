<?php
// src/Views/changes.php
declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteChanges = !empty($perms['changes']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');

    if (!$canWriteChanges) {
        $flashError = 'Non hai i permessi di scrittura sul Change Management.';
    } elseif ($action === 'create_change') {
        $code = trim((string)($_POST['code'] ?? ''));
        $title = trim((string)($_POST['title'] ?? ''));
        $description = trim((string)($_POST['description'] ?? ''));
        $changeType = (string)($_POST['change_type'] ?? 'normal');
        $hostIds = array_values(array_unique(array_filter(
            array_map('intval', (array)($_POST['host_ids'] ?? [])),
            static fn (int $v): bool => $v > 0
        )));

        if ($code === '' || $title === '') {
            $flashError = 'Codice e titolo del Change Request sono obbligatori.';
            $activeModal = 'modal-new-change';
        } else {
            $res = $api->request('POST', 'changes', [
                'code' => $code,
                'title' => $title,
                'description' => $description !== '' ? $description : null,
                'change_type' => $changeType,
            ]);
            if (empty($res['ok']) || !is_array($res['data'])) {
                $flashError = 'Errore creazione Change Request: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-change';
            } else {
                $changeId = (int)($res['data']['id'] ?? 0);
                $linked = 0;
                if ($changeId > 0) {
                    foreach ($hostIds as $hid) {
                        $linkRes = $api->request('POST', "changes/{$changeId}/hosts", ['host_id' => $hid]);
                        if (!empty($linkRes['ok'])) {
                            $linked++;
                        }
                    }
                }
                $flashSuccess = "Change Request '{$code}' creato" . ($linked > 0 ? " con {$linked} nodi collegati." : '.');
            }
        }
    }
}

$chgRes = $api->request('GET', 'changes');
$changes = ($chgRes['ok'] && is_array($chgRes['data'])) ? $chgRes['data'] : [];

$hostsRes = $api->request('GET', 'hosts');
$hosts = ($hostsRes['ok'] && is_array($hostsRes['data'])) ? $hostsRes['data'] : [];
?>
<div id="changesPage" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>">

<?php if ($canWriteChanges): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-change">Nuovo Change Request</button>
</div>

<dialog id="modal-new-change" class="modal" aria-labelledby="modal-new-change-title">
  <div class="modal-header">
    <h3 id="modal-new-change-title">Nuovo Change Request</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="action" value="create_change">
    <div class="grid-2">
      <label>Codice RFC <input type="text" name="code" placeholder="CHG-2026-0010" required></label>
      <label>Titolo <input type="text" name="title" placeholder="Aggiornamento OpenSSH" required></label>
      <label>Tipo
        <select name="change_type">
          <option value="standard">Standard</option>
          <option value="normal" selected>Normal</option>
          <option value="emergency">Emergency</option>
        </select>
      </label>
      <label>Nodi Coinvolti
        <select name="host_ids[]" multiple size="5">
          <?php foreach ($hosts as $h): ?>
            <option value="<?= (int)$h['id'] ?>"><?= htmlspecialchars((string)$h['ip_address'] . ' (' . ($h['hostname'] ?? '-') . ')', ENT_QUOTES, 'UTF-8') ?></option>
          <?php endforeach; ?>
        </select>
      </label>
    </div>
    <label>Descrizione <textarea name="description" rows="2"></textarea></label>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Registra Change</button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2>Change Requests & Drift Status</h2>
  <table>
    <thead><tr><th>Codice</th><th>Titolo</th><th>Stato</th><th>Nodi / Drift</th></tr></thead>
    <tbody>
      <?php foreach ($changes as $c): ?>
        <tr>
          <td><code><?= htmlspecialchars((string)$c['code'], ENT_QUOTES, 'UTF-8') ?></code></td>
          <td><?= htmlspecialchars((string)$c['title'], ENT_QUOTES, 'UTF-8') ?></td>
          <td><span class="badge"><?= htmlspecialchars((string)$c['status'], ENT_QUOTES, 'UTF-8') ?></span></td>
          <td>
            <?php foreach ((array)($c['hosts'] ?? []) as $hl): ?>
              <div>Host #<?= (int)$hl['host_id'] ?>: <span class="badge"><?= htmlspecialchars((string)$hl['drift_status'], ENT_QUOTES, 'UTF-8') ?></span></div>
            <?php endforeach; ?>
          </td>
        </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

</div>
<script src="/js/modals.js" defer></script>
