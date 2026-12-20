<?php
/**
 * Vista delle preferenze del profilo utente di Nidan-ng.
 *
 * Permette all'utente autenticato di consultare i propri dati, aggiornare
 * l'indirizzo email e — per gli account locali — cambiare la password.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var array<string, mixed> $myAcl */

$prefSuccess = null;
$prefError = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $prefAction = (string)($_POST['pref_action'] ?? '');

    if ($prefAction === 'update_email') {
        $email = trim((string)($_POST['email'] ?? ''));

        if ($email === '') {
            $prefError = 'Inserisci un indirizzo email valido.';
        } else {
            $res = $api->request('PATCH', 'me/profile', ['email' => $email]);
            if (!empty($res['ok'])) {
                $prefSuccess = 'Indirizzo email aggiornato con successo.';
            } else {
                $prefError = 'Errore aggiornamento email: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($prefAction === 'update_language') {
        $language = strtolower(trim((string)($_POST['language'] ?? '')));
        if (!in_array($language, ['en', 'it'], true)) {
            $prefError = 'Lingua non valida.';
        } else {
            $res = $api->request('PATCH', 'me/profile', ['language' => $language]);
            if (!empty($res['ok'])) {
                \Nidan\I18n\LangTools::setLocale($language);
                $prefSuccess = 'Lingua aggiornata con successo.';
            } else {
                $prefError = 'Errore aggiornamento lingua: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($prefAction === 'change_password') {
        $currentPassword = (string)($_POST['current_password'] ?? '');
        $newPassword = (string)($_POST['new_password'] ?? '');
        $confirmPassword = (string)($_POST['confirm_password'] ?? '');

        if ($currentPassword === '' || $newPassword === '' || $confirmPassword === '') {
            $prefError = 'Compila tutti i campi della password.';
        } elseif (strlen($newPassword) < 8) {
            $prefError = 'La nuova password deve contenere almeno 8 caratteri.';
        } elseif ($newPassword !== $confirmPassword) {
            $prefError = 'La conferma non coincide con la nuova password.';
        } else {
            $res = $api->request('POST', 'me/password', [
                'current_password' => $currentPassword,
                'new_password' => $newPassword,
            ]);
            if (!empty($res['ok'])) {
                $prefSuccess = 'Password aggiornata con successo.';
            } else {
                $prefError = 'Errore cambio password: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    }
}

$profileRes = $api->request('GET', 'me/profile');
$profile = (!empty($profileRes['ok']) && is_array($profileRes['data'])) ? $profileRes['data'] : null;
$isLocalAccount = ($profile['auth_provider'] ?? 'local') === 'local';
$currentLanguage = (string)($profile['language'] ?? 'en');
?>
<?php if ($profile === null): ?>
  <div class="card">
    <p class="alert alert-err">Impossibile caricare il profilo utente.</p>
  </div>
<?php else: ?>
  <div class="card">
    <h2>Profilo Utente</h2>
    <table>
      <tbody>
        <tr>
          <th>Username</th>
          <td><code><?= htmlspecialchars((string)($profile['username'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></td>
        </tr>
        <tr>
          <th>Email</th>
          <td><?= htmlspecialchars((string)($profile['email'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></td>
        </tr>
        <tr>
          <th>Ruolo</th>
          <td><?= htmlspecialchars((string)($profile['role'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></td>
        </tr>
        <tr>
          <th>Provider di autenticazione</th>
          <td><?= htmlspecialchars(strtoupper((string)($profile['auth_provider'] ?? '-')), ENT_QUOTES, 'UTF-8') ?></td>
        </tr>
        <tr>
          <th>Lingua</th>
          <td><?= htmlspecialchars($currentLanguage === 'it' ? 'Italiano' : 'Inglese', ENT_QUOTES, 'UTF-8') ?></td>
        </tr>
      </tbody>
    </table>
  </div>

  <?php if ($prefSuccess !== null): ?>
    <div class="alert alert-ok"><?= htmlspecialchars($prefSuccess, ENT_QUOTES, 'UTF-8') ?></div>
  <?php endif; ?>
  <?php if ($prefError !== null): ?>
    <div class="alert alert-err"><?= htmlspecialchars($prefError, ENT_QUOTES, 'UTF-8') ?></div>
  <?php endif; ?>

  <div class="grid-2">
    <div class="card">
      <h3>Cambia Email</h3>
      <form method="post" autocomplete="off">
        <input type="hidden" name="pref_action" value="update_email">
        <label>Nuovo indirizzo email
          <input type="email" name="email" value="<?= htmlspecialchars((string)($profile['email'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" required>
        </label>
        <button type="submit" class="btn btn-primary">Salva Email</button>
      </form>
    </div>

    <div class="card">
      <h3>Cambia Password</h3>
      <?php if ($isLocalAccount): ?>
        <form method="post" autocomplete="off">
          <input type="hidden" name="pref_action" value="change_password">
          <label>Password attuale
            <input type="password" name="current_password" required>
          </label>
          <label>Nuova password (min. 8 caratteri)
            <input type="password" name="new_password" minlength="8" required>
          </label>
          <label>Conferma nuova password
            <input type="password" name="confirm_password" minlength="8" required>
          </label>
          <button type="submit" class="btn btn-primary">Aggiorna Password</button>
        </form>
      <?php else: ?>
        <p class="muted">La password di questo account è gestita dal provider esterno (LDAP) e non può essere modificata da qui.</p>
      <?php endif; ?>
    </div>

    <div class="card">
      <h3>Lingua dell'interfaccia</h3>
      <form method="post">
        <input type="hidden" name="pref_action" value="update_language">
        <label>Lingua
          <select name="language">
            <option value="en" <?= $currentLanguage === 'en' ? 'selected' : '' ?>>Inglese</option>
            <option value="it" <?= $currentLanguage === 'it' ? 'selected' : '' ?>>Italiano</option>
          </select>
        </label>
        <button type="submit" class="btn btn-primary">Salva Lingua</button>
      </form>
    </div>
  </div>
<?php endif; ?>
