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
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
$extractGroupIds = static function (): array {
    $raw = $_POST['group_ids'] ?? [];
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
    } elseif ($action === 'update_contact') {
        $contactId = (int)($_POST['contact_id'] ?? 0);
        $firstName = trim((string)($_POST['first_name'] ?? ''));
        $lastName = trim((string)($_POST['last_name'] ?? ''));
        $taxCode = trim((string)($_POST['tax_code'] ?? ''));
        $email = trim((string)($_POST['email'] ?? ''));
        $notes = trim((string)($_POST['notes'] ?? ''));
        $groupIds = $extractGroupIds();
        $editModalId = $contactId > 0 ? 'modal-edit-contact-' . $contactId : 'modal-new-contact';
        if ($contactId <= 0 || $firstName === '' || $lastName === '' || $taxCode === '' || $email === '') {
            $flashError = 'Nome, cognome, codice fiscale ed email sono obbligatori.';
            $activeModal = $editModalId;
        } else {
            $res = $api->request('PATCH', "contacts/{$contactId}", [
                'first_name' => $firstName,
                'last_name' => $lastName,
                'tax_code' => $taxCode,
                'email' => $email,
                'notes' => $notes !== '' ? $notes : null,
                'group_ids' => $groupIds,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = 'Referente aggiornato.';
            } else {
                $flashError = 'Errore aggiornamento referente: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = $editModalId;
            }
        }
    } elseif ($action === 'create_group') {
        $name = trim((string)($_POST['name'] ?? ''));
        $description = trim((string)($_POST['description'] ?? ''));

        if ($name === '') {
            $flashError = 'Il nome del gruppo è obbligatorio.';
            $activeModal = 'modal-new-group';
        } else {
            $res = $api->request('POST', 'contact-groups', [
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
$gRes = $api->request('GET', 'contact-groups');
$groups = ($gRes['ok'] && is_array($gRes['data'])) ? $gRes['data'] : [];

$groupNameById = [];
foreach ($groups as $g) {
    $groupNameById[(int)($g['id'] ?? 0)] = (string)($g['name'] ?? '');
}
$contactGroupMap = [];
foreach ($groups as $g) {
    $gid = (int)($g['id'] ?? 0);
    foreach ((array)($g['members'] ?? []) as $member) {
        if (($member['member_type'] ?? '') === 'contact' && !empty($member['contact_id'])) {
            $contactGroupMap[(int)$member['contact_id']][] = $gid;
        }
    }
}
?>
<div id="contactsPage" data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>">

<?php if ($canWriteContacts): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-contact"><?= $esc($t('Aggiungi referente')) ?></button>
  <button type="button" class="btn" data-open-modal="modal-new-group"><?= $esc($t('Nuovo gruppo funzionale')) ?></button>
</div>

<dialog id="modal-new-contact" class="modal" aria-labelledby="modal-new-contact-title">
  <div class="modal-header">
    <h3 id="modal-new-contact-title"><?= $esc($t('Aggiungi referente')) ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="action" value="create_contact">
    <div class="grid-2">
      <label><?= $esc($t('Nome')) ?> <input type="text" name="first_name" required></label>
      <label><?= $esc($t('Cognome')) ?> <input type="text" name="last_name" required></label>
      <label><?= $esc($t('Codice Fiscale')) ?> <input type="text" name="tax_code" maxlength="16" required></label>
      <label><?= $esc($t('Indirizzo Mail')) ?> <input type="email" name="email" required></label>
    </div>
    <label><?= $esc($t('Note')) ?> <textarea name="notes" rows="2"></textarea></label>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
      <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Referente')) ?></button>
    </div>
  </form>
</dialog>

<dialog id="modal-new-group" class="modal" aria-labelledby="modal-new-group-title">
  <div class="modal-header">
    <h3 id="modal-new-group-title"><?= $esc($t('Nuovo gruppo funzionale')) ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="action" value="create_group">
    <label><?= $esc($t('Nome Gruppo')) ?> <input type="text" name="name" placeholder="Sistemisti Linux" required></label>
    <label><?= $esc($t('Descrizione')) ?> <textarea name="description" rows="2"></textarea></label>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
      <button type="submit" class="btn btn-primary"><?= $esc($t('Crea Gruppo')) ?></button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2><?= $esc($t('Referenti')) ?></h2>
  <table>
    <thead>
      <tr>
        <th><?= $esc($t('Cognome & Nome')) ?></th>
        <th><?= $esc($t('Codice Fiscale')) ?></th>
        <th>Email</th>
        <th><?= $esc($t('Gruppi')) ?></th>
        <th><?= $esc($t('Note')) ?></th>
        <?php if ($canWriteContacts): ?><th><?= $esc($t('Azioni')) ?></th><?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($contacts as $c): ?>
        <?php
          $cid = (int)($c['id'] ?? 0);
          $contactGroupIds = [];
          if (is_array($c['group_ids'] ?? null)) {
              $contactGroupIds = array_map('intval', $c['group_ids']);
          }
          if (!$contactGroupIds && isset($contactGroupMap[$cid])) {
              $contactGroupIds = $contactGroupMap[$cid];
          }
        ?>
        <tr>
          <td><?= $esc((string)($c['last_name'] ?? '') . ' ' . (string)($c['first_name'] ?? '')) ?></td>
          <td><code><?= $esc((string)($c['tax_code'] ?? '')) ?></code></td>
          <td><?= $esc((string)($c['email'] ?? '')) ?></td>
          <td>
            <?php if ($contactGroupIds): ?>
              <?php foreach (array_unique($contactGroupIds) as $gid): ?>
                <?php if (isset($groupNameById[$gid])): ?>
                  <span class="badge"><?= $esc($groupNameById[$gid]) ?></span>
                <?php endif; ?>
              <?php endforeach; ?>
            <?php else: ?>
              <span class="muted"><?= $esc($t('Nessun gruppo')) ?></span>
            <?php endif; ?>
          </td>
          <td><?= $esc((string)($c['notes'] ?? '')) ?></td>
          <?php if ($canWriteContacts): ?>
            <td>
              <button type="button" class="btn btn-sm" data-open-modal="modal-edit-contact-<?= $cid ?>"
                      title="<?= $esc($t('Modifica')) ?>" aria-label="<?= $esc($t('Modifica')) ?>">
                <i class="fa-solid fa-pen" aria-hidden="true"></i>
              </button>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      <?php if (!$contacts): ?>
        <tr><td colspan="<?= $canWriteContacts ? 6 : 5 ?>" class="muted"><?= $esc($t('Nessun referente presente.')) ?></td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

<?php if ($canWriteContacts): ?>
  <?php foreach ($contacts as $c): ?>
    <?php
      $cid = (int)($c['id'] ?? 0);
      $contactGroupIds = is_array($c['group_ids'] ?? null) ? array_map('intval', $c['group_ids']) : ($contactGroupMap[$cid] ?? []);
    ?>
    <dialog id="modal-edit-contact-<?= $cid ?>" class="modal" aria-labelledby="modal-edit-contact-title-<?= $cid ?>">
      <div class="modal-header">
        <h3 id="modal-edit-contact-title-<?= $cid ?>"><?= $esc($t('Modifica Referente')) ?></h3>
        <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
      </div>
      <form method="post" class="modal-body">
        <input type="hidden" name="action" value="update_contact">
        <input type="hidden" name="contact_id" value="<?= $cid ?>">
        <div class="grid-2">
          <label><?= $esc($t('Nome')) ?>
            <input type="text" name="first_name" value="<?= $esc((string)($c['first_name'] ?? '')) ?>" required>
          </label>
          <label><?= $esc($t('Cognome')) ?>
            <input type="text" name="last_name" value="<?= $esc((string)($c['last_name'] ?? '')) ?>" required>
          </label>
          <label><?= $esc($t('Codice Fiscale')) ?>
            <input type="text" name="tax_code" value="<?= $esc((string)($c['tax_code'] ?? '')) ?>" maxlength="16" required>
          </label>
          <label><?= $esc($t('Indirizzo Mail')) ?>
            <input type="email" name="email" value="<?= $esc((string)($c['email'] ?? '')) ?>" required>
          </label>
        </div>
        <label><?= $esc($t('Note')) ?>
          <textarea name="notes" rows="2"><?= $esc((string)($c['notes'] ?? '')) ?></textarea>
        </label>
        <fieldset class="form-fieldset">
          <legend><?= $esc($t('Gruppi funzionali di appartenenza')) ?></legend>
          <?php if ($groups): ?>
            <div class="checkbox-wrap">
              <?php foreach ($groups as $g): ?>
                <?php $gid = (int)($g['id'] ?? 0); ?>
                <label class="checkbox-inline">
                  <input type="checkbox" name="group_ids[]" value="<?= $gid ?>" class="checkbox-auto"
                         <?= in_array($gid, $contactGroupIds, true) ? 'checked' : '' ?>>
                  <span><?= $esc((string)($g['name'] ?? '')) ?></span>
                </label>
              <?php endforeach; ?>
            </div>
          <?php else: ?>
            <p class="muted"><?= $esc($t('Nessun gruppo configurato.')) ?></p>
          <?php endif; ?>
        </fieldset>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
          <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Modifiche')) ?></button>
        </div>
      </form>
    </dialog>
  <?php endforeach; ?>
<?php endif; ?>

<div class="card">
  <h2><?= $esc($t('Gruppi funzionali')) ?></h2>
  <table>
    <thead>
      <tr>
        <th><?= $esc($t('Nome')) ?></th>
        <th><?= $esc($t('Descrizione')) ?></th>
        <th><?= $esc($t('Membri')) ?></th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($groups as $g): ?>
        <?php $gid = (int)($g['id'] ?? 0); ?>
        <tr>
          <td>
            <button type="button" class="group-link" data-open-modal="modal-group-members-<?= $gid ?>">
              <strong><?= $esc((string)($g['name'] ?? '')) ?></strong>
            </button>
          </td>
          <td class="muted"><?= $esc((string)($g['description'] ?? '—')) ?></td>
          <td><?= (int)($g['members_count'] ?? count((array)($g['members'] ?? []))) ?></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$groups): ?>
        <tr><td colspan="3" class="muted"><?= $esc($t('Nessun gruppo presente.')) ?></td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

<?php foreach ($groups as $g): ?>
  <?php
    $gid = (int)($g['id'] ?? 0);
    $gMembers = is_array($g['members'] ?? null) ? $g['members'] : [];
  ?>
  <dialog id="modal-group-members-<?= $gid ?>" class="modal" aria-labelledby="modal-group-members-title-<?= $gid ?>">
    <div class="modal-header">
      <h3 id="modal-group-members-title-<?= $gid ?>">
        <?= $esc($t('Membri del gruppo funzionale {name}', ['name' => (string)($g['name'] ?? '')])) ?>
      </h3>
      <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
    </div>
    <div class="modal-body">
      <?php if (!$gMembers): ?>
        <p class="muted"><?= $esc($t('Nessun membro in questo gruppo.')) ?></p>
      <?php else: ?>
        <table>
          <thead>
            <tr>
              <th><?= $esc($t('Membro')) ?></th>
              <th><?= $esc($t('Tipo')) ?></th>
              <th>Email</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($gMembers as $member): ?>
              <?php $memberType = (string)($member['member_type'] ?? ''); ?>
              <tr>
                <td><strong><?= $esc((string)($member['display_name'] ?? ('#' . (int)($member['id'] ?? 0)))) ?></strong></td>
                <td>
                  <span class="badge">
                    <?= $esc($memberType === 'user' ? $t('Utente') : $t('Referente')) ?>
                  </span>
                </td>
                <td><?= !empty($member['email']) ? $esc((string)$member['email']) : '<span class="muted">—</span>' ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      <?php endif; ?>
      <div class="modal-actions">
        <button type="button" class="btn" data-close-modal><?= $esc($t('Chiudi')) ?></button>
      </div>
    </div>
  </dialog>
<?php endforeach; ?>

</div>
<script src="/js/modals.js" defer></script>
