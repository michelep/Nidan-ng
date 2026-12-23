<?php
/**
 * Vista di gestione utenti attivi, gruppi dinamici e regole ACL (read/write) di Nidan-ng.
 *
 * Cosa fa questo codice:
 * - Mostra gli utenti attivi e tutti i gruppi con azioni di modifica/eliminazione.
 * - Gestisce creazione/modifica utenti (inclusa l'assegnazione ai gruppi) tramite modali.
 * - Gestisce creazione/modifica gruppi e configurazione ACL tramite modali dedicati.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteUsers = !empty($perms['users']['write']) || !empty($myAcl['is_admin']);
$features = (isset($myAcl['features']) && is_array($myAcl['features'])) ? $myAcl['features'] : [];
$activeModal = null;
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);

$buildRulesPayload = static function (array $postedRules, array $featuresList): array {
    $payload = [];
    foreach (array_keys($featuresList) as $featKey) {
        $rowIn = (isset($postedRules[$featKey]) && is_array($postedRules[$featKey])) ? $postedRules[$featKey] : [];
        $canWrite = !empty($rowIn['write']);
        $canRead = $canWrite || !empty($rowIn['read']);
        $payload[] = [
            'feature' => (string)$featKey,
            'can_read' => $canRead,
            'can_write' => $canWrite,
        ];
    }
    return $payload;
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $aclAction = (string)($_POST['acl_action'] ?? '');

    if (!$canWriteUsers) {
        $flashError = 'Non hai i permessi di scrittura sulla gestione Utenti, Gruppi & ACL.';
    } elseif ($aclAction === 'create_group') {
        $name = trim((string)($_POST['group_name'] ?? ''));
        $desc = trim((string)($_POST['group_description'] ?? ''));
        if ($name === '') {
            $flashError = 'Il nome del gruppo è obbligatorio.';
            $activeModal = 'modal-new-group';
        } else {
            $res = $api->request('POST', 'acl/groups', [
                'name' => $name,
                'description' => $desc !== '' ? $desc : null,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = "Gruppo '{$name}' creato.";
            } else {
                $flashError = 'Errore creazione gruppo: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-group';
            }
        }
    } elseif ($aclAction === 'save_group') {
        $groupId = (int)($_POST['group_id'] ?? 0);
        $name = trim((string)($_POST['group_name'] ?? ''));
        $desc = trim((string)($_POST['group_description'] ?? ''));
        $postedRules = (isset($_POST['rules']) && is_array($_POST['rules'])) ? $_POST['rules'] : [];
        $editModal = $groupId > 0 ? 'modal-edit-group-' . $groupId : 'modal-new-group';
        if ($groupId <= 0 || $name === '') {
            $flashError = 'Dati gruppo non validi.';
            $activeModal = $editModal;
        } else {
            $groupRes = $api->request('PATCH', "acl/groups/{$groupId}", [
                'name' => $name,
                'description' => $desc !== '' ? $desc : null,
            ]);
            if (empty($groupRes['ok'])) {
                $flashError = 'Errore aggiornamento gruppo: ' . (string)($groupRes['error'] ?? 'errore sconosciuto');
                $activeModal = $editModal;
            } else {
                $rulesRes = $api->request('PUT', "acl/groups/{$groupId}/rules", [
                    'rules' => $buildRulesPayload($postedRules, $features),
                ]);
                if (!empty($rulesRes['ok'])) {
                    $flashSuccess = 'Gruppo aggiornato e regole ACL salvate.';
                } else {
                    $flashError = 'Errore salvataggio regole ACL: ' . (string)($rulesRes['error'] ?? 'errore sconosciuto');
                    $activeModal = $editModal;
                }
            }
        }
    } elseif ($aclAction === 'delete_group') {
        $groupId = (int)($_POST['group_id'] ?? 0);
        if ($groupId <= 0) {
            $flashError = 'ID gruppo non valido.';
        } else {
            $res = $api->request('DELETE', "acl/groups/{$groupId}");
            if (!empty($res['ok'])) {
                $flashSuccess = "Gruppo #{$groupId} eliminato.";
            } else {
                $flashError = 'Errore eliminazione gruppo: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($aclAction === 'create_user') {
        $username = trim((string)($_POST['username'] ?? ''));
        $email = trim((string)($_POST['email'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $role = (string)($_POST['role'] ?? 'viewer');
        $groupIds = array_values(array_unique(array_filter(array_map('intval', (array)($_POST['group_ids'] ?? [])), static fn (int $v): bool => $v > 0)));

        if ($username === '' || $email === '' || strlen($password) < 8) {
            $flashError = 'Compila username, email e una password di almeno 8 caratteri.';
            $activeModal = 'modal-new-user';
        } else {
            $res = $api->request('POST', 'acl/users', [
                'username' => $username,
                'email' => $email,
                'password' => $password,
                'role' => $role,
                'group_ids' => $groupIds,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = "Utente '{$username}' creato.";
            } else {
                $flashError = 'Errore creazione utente: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-user';
            }
        }
    } elseif ($aclAction === 'update_user') {
        $userId = (int)($_POST['user_id'] ?? 0);
        $username = trim((string)($_POST['username'] ?? ''));
        $email = trim((string)($_POST['email'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $role = (string)($_POST['role'] ?? 'viewer');
        $groupIds = array_values(array_unique(array_filter(array_map('intval', (array)($_POST['group_ids'] ?? [])), static fn (int $v): bool => $v > 0)));
        $editModal = $userId > 0 ? 'modal-edit-user-' . $userId : 'modal-new-user';

        if ($userId <= 0 || $username === '' || $email === '') {
            $flashError = 'Dati utente non validi.';
            $activeModal = $editModal;
        } elseif ($password !== '' && strlen($password) < 8) {
            $flashError = 'La password deve contenere almeno 8 caratteri.';
            $activeModal = $editModal;
        } else {
            $body = [
                'username' => $username,
                'email' => $email,
                'role' => $role,
                'group_ids' => $groupIds,
            ];
            if ($password !== '') {
                $body['password'] = $password;
            }
            $res = $api->request('PATCH', "acl/users/{$userId}", $body);
            if (!empty($res['ok'])) {
                $flashSuccess = 'Utente aggiornato.';
            } else {
                $flashError = 'Errore aggiornamento utente: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = $editModal;
            }
        }
    } elseif ($aclAction === 'delete_user') {
        $userId = (int)($_POST['user_id'] ?? 0);
        if ($userId <= 0) {
            $flashError = 'ID utente non valido.';
        } else {
            $res = $api->request('DELETE', "acl/users/{$userId}");
            if (!empty($res['ok'])) {
                $flashSuccess = 'Utente eliminato.';
            } else {
                $flashError = 'Errore eliminazione utente: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    }
}

$groupsRes = $api->request('GET', 'acl/groups');
$groups = (!empty($groupsRes['ok']) && is_array($groupsRes['data'])) ? $groupsRes['data'] : [];

$usersRes = $api->request('GET', 'acl/users');
$users = (!empty($usersRes['ok']) && is_array($usersRes['data'])) ? $usersRes['data'] : [];
$users = array_values(array_filter($users, static function ($user): bool {
    if (!is_array($user)) {
        return false;
    }
    return array_key_exists('is_active', $user) ? !empty($user['is_active']) : true;
}));

$groupNameById = [];
foreach ($groups as $g) {
    $groupNameById[(int)($g['id'] ?? 0)] = (string)($g['name'] ?? '');
}
$usersByGroup = [];
foreach ($users as $u) {
    foreach ((array)($u['group_ids'] ?? []) as $gidRaw) {
        $gid = (int)$gidRaw;
        if ($gid > 0) {
            $usersByGroup[$gid][] = $u;
        }
    }
}
$roles = ['viewer', 'operator', 'admin'];
?>
<div id="usersAclPage" data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>">

<?php if ($canWriteUsers): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-user">Nuovo Utente</button>
  <button type="button" class="btn" data-open-modal="modal-new-group">Nuovo Gruppo</button>
</div>

<dialog id="modal-new-user" class="modal" aria-labelledby="modal-new-user-title">
  <div class="modal-header">
    <h3 id="modal-new-user-title">Nuovo Utente</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="acl_action" value="create_user">
    <div class="grid-2">
      <label>Username <input type="text" name="username" required maxlength="120" autocomplete="off"></label>
      <label>Email <input type="email" name="email" required maxlength="255"></label>
      <label>Password <input type="password" name="password" required minlength="8" autocomplete="new-password"></label>
      <label>Ruolo Base
        <select name="role">
          <?php foreach ($roles as $role): ?>
            <option value="<?= $esc($role) ?>" <?= $role === 'viewer' ? 'selected' : '' ?>><?= $esc($role) ?></option>
          <?php endforeach; ?>
        </select>
      </label>
    </div>
    <fieldset class="form-fieldset">
      <legend>Gruppi di appartenenza</legend>
      <?php if ($groups): ?>
        <div class="checkbox-wrap">
          <?php foreach ($groups as $g): ?>
            <?php $gid = (int)($g['id'] ?? 0); ?>
            <label class="checkbox-inline">
              <input type="checkbox" name="group_ids[]" value="<?= $gid ?>" class="checkbox-auto">
              <span><?= $esc((string)($g['name'] ?? '')) ?></span>
            </label>
          <?php endforeach; ?>
        </div>
      <?php else: ?>
        <p class="muted">Nessun gruppo configurato.</p>
      <?php endif; ?>
    </fieldset>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Crea Utente</button>
    </div>
  </form>
</dialog>

<dialog id="modal-new-group" class="modal" aria-labelledby="modal-new-group-title">
  <div class="modal-header">
    <h3 id="modal-new-group-title">Nuovo Gruppo</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="acl_action" value="create_group">
    <label>Nome Gruppo
      <input type="text" name="group_name" required maxlength="120" placeholder="es. Soc-Analysts oppure Network-Ops">
    </label>
    <label>Descrizione
      <input type="text" name="group_description" placeholder="Ambito operativo o note">
    </label>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Crea Gruppo</button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2>Utenti Attivi</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Utente</th>
        <th>Email</th>
        <th>Ruolo</th>
        <th>Stato</th>
        <th>Gruppi</th>
        <?php if ($canWriteUsers): ?><th>Azioni</th><?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($users as $u): ?>
        <?php
          $uid = (int)($u['id'] ?? 0);
          $uGroups = array_map('intval', (array)($u['group_ids'] ?? []));
          $isBuiltinAdmin = !empty($u['is_builtin_admin']) || strtolower(trim((string)($u['username'] ?? ''))) === 'admin';
        ?>
        <tr>
          <td><code>#<?= $uid ?></code></td>
          <td>
            <strong><?= $esc((string)($u['username'] ?? '')) ?></strong>
            <?php if ($isBuiltinAdmin): ?><span class="badge badge-up">admin</span><?php endif; ?>
          </td>
          <td><?= $esc((string)($u['email'] ?? '')) ?></td>
          <td><span class="badge"><?= $esc((string)($u['role'] ?? '')) ?></span></td>
          <td><span class="badge badge-up">Attivo</span></td>
          <td>
            <?php if ($uGroups): ?>
              <?php foreach ($uGroups as $gid): ?>
                <?php if (isset($groupNameById[$gid])): ?>
                  <span class="badge"><?= $esc($groupNameById[$gid]) ?></span>
                <?php endif; ?>
              <?php endforeach; ?>
            <?php else: ?>
              <span class="muted">Nessun gruppo</span>
            <?php endif; ?>
          </td>
          <?php if ($canWriteUsers): ?>
            <td>
              <div class="action-group">
                <button type="button" class="btn btn-sm" data-open-modal="modal-edit-user-<?= $uid ?>"
                        title="Modifica" aria-label="Modifica">
                  <i class="fa-solid fa-pen" aria-hidden="true"></i>
                </button>
                <?php if (!$isBuiltinAdmin): ?>
                  <?php
                    $deleteUserMsg = $t('Eliminare l\'utente "{name}"?', ['name' => (string)($u['username'] ?? '')]);
                  ?>
                  <form method="post" class="inline-form" data-confirm="<?= $esc($deleteUserMsg) ?>">
                    <input type="hidden" name="acl_action" value="delete_user">
                    <input type="hidden" name="user_id" value="<?= $uid ?>">
                    <button type="submit" class="btn btn-sm btn-danger" title="Elimina" aria-label="Elimina">
                      <i class="fa-solid fa-trash" aria-hidden="true"></i>
                    </button>
                  </form>
                <?php endif; ?>
              </div>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      <?php if (!$users): ?>
        <tr><td colspan="<?= $canWriteUsers ? 7 : 6 ?>" class="muted">Nessun utente attivo.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

<?php if ($canWriteUsers): ?>
  <?php foreach ($users as $u): ?>
    <?php
      $uid = (int)($u['id'] ?? 0);
      $uGroups = array_map('intval', (array)($u['group_ids'] ?? []));
    ?>
    <dialog id="modal-edit-user-<?= $uid ?>" class="modal" aria-labelledby="modal-edit-user-title-<?= $uid ?>">
      <div class="modal-header">
        <h3 id="modal-edit-user-title-<?= $uid ?>">Modifica Utente</h3>
        <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
      </div>
      <form method="post" class="modal-body">
        <input type="hidden" name="acl_action" value="update_user">
        <input type="hidden" name="user_id" value="<?= $uid ?>">
        <div class="grid-2">
          <label>Username
            <input type="text" name="username" value="<?= $esc((string)($u['username'] ?? '')) ?>" required maxlength="120" autocomplete="off">
          </label>
          <label>Email
            <input type="email" name="email" value="<?= $esc((string)($u['email'] ?? '')) ?>" required maxlength="255">
          </label>
          <label>Ruolo Base
            <select name="role">
              <?php foreach ($roles as $role): ?>
                <option value="<?= $esc($role) ?>" <?= ((string)($u['role'] ?? 'viewer')) === $role ? 'selected' : '' ?>><?= $esc($role) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>Password (opzionale)
            <input type="password" name="password" minlength="8" autocomplete="new-password"
                   placeholder="<?= $esc($t('Lascia vuoto per mantenere la password attuale')) ?>">
          </label>
        </div>
        <fieldset class="form-fieldset">
          <legend>Gruppi di appartenenza</legend>
          <?php if ($groups): ?>
            <div class="checkbox-wrap">
              <?php foreach ($groups as $g): ?>
                <?php $gid = (int)($g['id'] ?? 0); ?>
                <label class="checkbox-inline">
                  <input type="checkbox" name="group_ids[]" value="<?= $gid ?>"
                         <?= in_array($gid, $uGroups, true) ? 'checked' : '' ?> class="checkbox-auto">
                  <span><?= $esc((string)($g['name'] ?? '')) ?></span>
                </label>
              <?php endforeach; ?>
            </div>
          <?php else: ?>
            <p class="muted">Nessun gruppo configurato.</p>
          <?php endif; ?>
        </fieldset>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal>Annulla</button>
          <button type="submit" class="btn btn-primary">Salva Modifiche</button>
        </div>
      </form>
    </dialog>
  <?php endforeach; ?>
<?php endif; ?>

<div class="card">
  <h2>Gruppi</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Nome</th>
        <th>Descrizione</th>
        <th>Stato</th>
        <?php if ($canWriteUsers): ?><th>Azioni</th><?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($groups as $g): ?>
        <?php
          $gid = (int)($g['id'] ?? 0);
          $isSysAdmin = !empty($g['is_system_admin']);
        ?>
        <tr>
          <td><code>#<?= $gid ?></code></td>
          <td>
            <button type="button" class="group-link" data-open-modal="modal-group-users-<?= $gid ?>">
              <strong><?= $esc((string)($g['name'] ?? '')) ?></strong>
            </button>
          </td>
          <td class="muted"><?= $esc((string)($g['description'] ?? '—')) ?></td>
          <td>
            <span class="badge <?= $isSysAdmin ? 'badge-up' : '' ?>">
              <?= $isSysAdmin ? 'Accesso Completo (Admins)' : 'Personalizzato' ?>
            </span>
          </td>
          <?php if ($canWriteUsers): ?>
            <td>
              <div class="action-group">
                <button type="button" class="btn btn-sm" data-open-modal="modal-edit-group-<?= $gid ?>"
                        title="Modifica" aria-label="Modifica">
                  <i class="fa-solid fa-pen" aria-hidden="true"></i>
                </button>
                <?php if (!$isSysAdmin): ?>
                  <?php $deleteGroupMsg = $t('Eliminare il gruppo "{name}"?', ['name' => (string)($g['name'] ?? '')]); ?>
                  <form method="post" class="inline-form" data-confirm="<?= $esc($deleteGroupMsg) ?>">
                    <input type="hidden" name="acl_action" value="delete_group">
                    <input type="hidden" name="group_id" value="<?= $gid ?>">
                    <button type="submit" class="btn btn-sm btn-danger" title="Elimina" aria-label="Elimina">
                      <i class="fa-solid fa-trash" aria-hidden="true"></i>
                    </button>
                  </form>
                <?php endif; ?>
              </div>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      <?php if (!$groups): ?>
        <tr><td colspan="<?= $canWriteUsers ? 5 : 4 ?>" class="muted">Nessun gruppo presente.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

<?php if ($canWriteUsers): ?>
  <?php foreach ($groups as $g): ?>
    <?php
      $gid = (int)($g['id'] ?? 0);
      $isSysAdmin = !empty($g['is_system_admin']);
      $activeRules = (isset($g['rules']) && is_array($g['rules'])) ? $g['rules'] : [];
    ?>
    <dialog id="modal-edit-group-<?= $gid ?>" class="modal" aria-labelledby="modal-edit-group-title-<?= $gid ?>">
      <div class="modal-header">
        <h3 id="modal-edit-group-title-<?= $gid ?>">Modifica Gruppo</h3>
        <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
      </div>
      <form method="post" class="modal-body">
        <input type="hidden" name="acl_action" value="save_group">
        <input type="hidden" name="group_id" value="<?= $gid ?>">
        <div class="grid-2">
          <label>Nome Gruppo
            <input type="text" name="group_name" value="<?= $esc((string)($g['name'] ?? '')) ?>" required maxlength="120"
                   <?= $isSysAdmin ? 'readonly' : '' ?>>
          </label>
          <label>Descrizione
            <input type="text" name="group_description" value="<?= $esc((string)($g['description'] ?? '')) ?>">
          </label>
        </div>
        <?php if ($isSysAdmin): ?>
          <p class="muted"><i class="fa-solid fa-circle-info" aria-hidden="true"></i> Il gruppo Admins dispone sempre di accesso completo (lettura e scrittura) su tutte le funzionalità.</p>
        <?php endif; ?>
        <table>
          <thead>
            <tr>
              <th>Funzionalità</th>
              <th>Chiave</th>
              <th>Lettura (Read)</th>
              <th>Scrittura (Write)</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($features as $featKey => $featLabel): ?>
              <?php
                $rData = (isset($activeRules[$featKey]) && is_array($activeRules[$featKey])) ? $activeRules[$featKey] : [];
                $canR = $isSysAdmin ? true : !empty($rData['can_read']);
                $canW = $isSysAdmin ? true : !empty($rData['can_write']);
                $featEsc = $esc((string)$featKey);
              ?>
              <tr>
                <td><?= $esc((string)$featLabel) ?></td>
                <td><code><?= $featEsc ?></code></td>
                <td>
                  <input type="checkbox" name="rules[<?= $featEsc ?>][read]" value="1"
                         <?= $canR ? 'checked' : '' ?> <?= $isSysAdmin ? 'disabled' : '' ?> class="checkbox-auto">
                </td>
                <td>
                  <input type="checkbox" name="rules[<?= $featEsc ?>][write]" value="1"
                         <?= $canW ? 'checked' : '' ?> <?= $isSysAdmin ? 'disabled' : '' ?> class="checkbox-auto">
                </td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal>Annulla</button>
          <button type="submit" class="btn btn-primary">Salva Modifiche</button>
        </div>
      </form>
    </dialog>
  <?php endforeach; ?>
<?php endif; ?>

<?php foreach ($groups as $g): ?>
  <?php
    $gid = (int)($g['id'] ?? 0);
    $groupUsers = $usersByGroup[$gid] ?? [];
  ?>
  <dialog id="modal-group-users-<?= $gid ?>" class="modal" aria-labelledby="modal-group-users-title-<?= $gid ?>">
    <div class="modal-header">
      <h3 id="modal-group-users-title-<?= $gid ?>"><?= $esc($t('Utenti nel gruppo {name}', ['name' => (string)($g['name'] ?? '')])) ?></h3>
      <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
    </div>
    <div class="modal-body">
      <?php if (!$groupUsers): ?>
        <p class="muted">Nessun utente appartiene a questo gruppo.</p>
      <?php else: ?>
        <table>
          <thead>
            <tr><th>ID</th><th>Utente</th><th>Email</th><th>Ruolo</th></tr>
          </thead>
          <tbody>
            <?php foreach ($groupUsers as $gu): ?>
              <tr>
                <td><code>#<?= (int)($gu['id'] ?? 0) ?></code></td>
                <td><strong><?= $esc((string)($gu['username'] ?? '')) ?></strong></td>
                <td><?= $esc((string)($gu['email'] ?? '')) ?></td>
                <td><span class="badge"><?= $esc((string)($gu['role'] ?? '')) ?></span></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      <?php endif; ?>
      <div class="modal-actions">
        <button type="button" class="btn" data-close-modal>Chiudi</button>
      </div>
    </div>
  </dialog>
<?php endforeach; ?>

</div>
<script src="/js/modals.js" defer></script>
<script src="/js/users_acl.js" defer></script>
