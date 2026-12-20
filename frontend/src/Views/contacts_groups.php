<?php
// src/Views/contacts_groups.php
declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteContacts = !empty($perms['contacts_groups']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');

    if (!$canWriteContacts) {
        $flashError = 'Non hai i permessi di scrittura su Referenti.';
    } elseif ($action === 'create_contact') {
        $firstName = trim((string)($_POST['first_name'] ?? ''));
        $lastName = trim((string)($_POST['last_name'] ?? ''));
        $taxCode = trim((string)($_POST['tax_code'] ?? ''));
        $email = trim((string)($_POST['email'] ?? ''));
        $notes = trim((string)($_POST['notes'] ?? ''));

        if ($firstName === '' || $lastName === '' || $taxCode === '' || $email === '') {
            $flashError = 'Nome, cognome, codice fiscale ed email sono obbligatori.';
            $activeModal = 'modal-new-contact';
        } else {
            $res = $api->request('POST', 'contacts', [
                'first_name' => $firstName,
                'last_name' => $lastName,
                'tax_code' => $taxCode,
                'email' => $email,
                'notes' => $notes !== '' ? $notes : null,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = "Referente '{$firstName} {$lastName}' salvato.";
            } else {
                $flashError = 'Errore creazione referente: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-contact';
            }
        }
    } elseif ($action === 'create_group') {
        $name = trim((string)($_POST['name'] ?? ''));
        $description = trim((string)($_POST['description'] ?? ''));

        if ($name === '') {
            $flashError = 'Il nome del gruppo è obbligatorio.';
            $activeModal = 'modal-new-group';
        } else {
            $res = $api->request('POST', 'groups', [
                'name' => $name,
                'description' => $description !== '' ? $description : null,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = "Gruppo '{$name}' creato.";
            } else {
                $flashError = 'Errore creazione gruppo: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-group';
            }
        }
    }
}

$cRes = $api->request('GET', 'contacts');
$contacts = ($cRes['ok'] && is_array($cRes['data'])) ? $cRes['data'] : [];
?>
<div id="contactsPage" data-active-modal="<?= htmlspecialchars((string)($activeModal ?? ''), ENT_QUOTES, 'UTF-8') ?>">

<?php if ($canWriteContacts): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-contact">Aggiungi referente</button>
  <button type="button" class="btn" data-open-modal="modal-new-group">Nuovo gruppo</button>
</div>

<dialog id="modal-new-contact" class="modal" aria-labelledby="modal-new-contact-title">
  <div class="modal-header">
    <h3 id="modal-new-contact-title">Aggiungi referente</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="action" value="create_contact">
    <div class="grid-2">
      <label>Nome <input type="text" name="first_name" required></label>
      <label>Cognome <input type="text" name="last_name" required></label>
      <label>Codice Fiscale <input type="text" name="tax_code" maxlength="16" required></label>
      <label>Indirizzo Mail <input type="email" name="email" required></label>
    </div>
    <label>Note <textarea name="notes" rows="2"></textarea></label>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Salva Referente</button>
    </div>
  </form>
</dialog>

<dialog id="modal-new-group" class="modal" aria-labelledby="modal-new-group-title">
  <div class="modal-header">
    <h3 id="modal-new-group-title">Nuovo gruppo</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="action" value="create_group">
    <label>Nome Gruppo <input type="text" name="name" placeholder="Sistemisti Linux" required></label>
    <label>Descrizione <textarea name="description" rows="2"></textarea></label>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Crea Gruppo</button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2>Referenti</h2>
  <table>
    <thead><tr><th>Cognome & Nome</th><th>Codice Fiscale</th><th>Email</th><th>Note</th></tr></thead>
    <tbody>
      <?php foreach ($contacts as $c): ?>
        <tr>
          <td><?= htmlspecialchars((string)($c['last_name'] ?? '') . ' ' . (string)($c['first_name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></td>
          <td><code><?= htmlspecialchars((string)($c['tax_code'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></td>
          <td><?= htmlspecialchars((string)($c['email'] ?? ''), ENT_QUOTES, 'UTF-8') ?></td>
          <td><?= htmlspecialchars((string)($c['notes'] ?? ''), ENT_QUOTES, 'UTF-8') ?></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$contacts): ?>
        <tr><td colspan="4" class="muted">Nessun referente presente.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

</div>
<script src="/js/modals.js" defer></script>
