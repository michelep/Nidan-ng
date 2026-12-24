<?php
/**
 * Vista delle preferenze del profilo utente di Nidan-ng.
 *
 * Permette all'utente autenticato di consultare i propri dati, aggiornare
 * l'indirizzo email e — per gli account locali — cambiare la password.
 */

declare(strict_types=1);

use Nidan\Auth\SessionAuth;
use Nidan\I18n\LangTools;

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var array<string, mixed> $myAcl */

$t = static fn(string $text, array $params = []): string => LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
$csrfToken = SessionAuth::csrfToken();
$prefSuccess = null;
$prefError = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $prefAction = (string)($_POST['pref_action'] ?? '');

    if (in_array($prefAction, ['update_digest', 'test_digest'], true)) {
        if (!SessionAuth::verifyCsrf((string)($_POST['csrf_token'] ?? ''))) {
            $prefError = $t('CSRF token non valido. Ricarica la pagina e riprova.');
        } elseif ($prefAction === 'update_digest') {
            $res = $api->request('PATCH', 'me/digest', [
                'enabled' => isset($_POST['digest_enabled']),
                'delivery_time' => trim((string)($_POST['delivery_time'] ?? '08:00')),
                'timezone' => trim((string)($_POST['timezone'] ?? 'UTC')),
                'channel' => (string)($_POST['channel'] ?? 'email'),
                'min_severity' => (string)($_POST['min_severity'] ?? 'medium'),
                'only_actionable_unacked' => isset($_POST['only_actionable_unacked']),
                'include_kev' => isset($_POST['include_kev']),
                'include_maintenance' => isset($_POST['include_maintenance']),
                'scope_mode' => (string)($_POST['scope_mode'] ?? 'all'),
                'skip_if_empty' => isset($_POST['skip_if_empty']),
            ]);
            if (!empty($res['ok'])) {
                $prefSuccess = $t('Preferenze Daily Digest aggiornate.');
            } else {
                $prefError = $t('Errore aggiornamento Daily Digest: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        } else {
            $res = $api->request('POST', 'me/digest/test');
            if (!empty($res['ok'])) {
                $prefSuccess = $t('Digest di test inviato.');
            } else {
                $prefError = $t('Errore invio digest di test: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($prefAction === 'update_email') {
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

$digestRes = $api->request('GET', 'me/digest');
$digestData = (!empty($digestRes['ok']) && is_array($digestRes['data'])) ? $digestRes['data'] : [];
$digestPrefs = is_array($digestData['preferences'] ?? null) ? $digestData['preferences'] : [];
$digestSmtp = is_array($digestData['smtp'] ?? null) ? $digestData['smtp'] : [];
$digestLastDelivery = is_array($digestData['last_delivery'] ?? null) ? $digestData['last_delivery'] : null;
$digestLastTest = is_array($digestData['last_test'] ?? null) ? $digestData['last_test'] : null;
$digestSmtpConfigured = !empty($digestSmtp['configured']);
$digestEnabled = !empty($digestPrefs['enabled']);
$digestDeliveryTime = (string)($digestPrefs['delivery_time'] ?? '08:00');
$digestTimezone = (string)($digestPrefs['timezone'] ?? 'UTC');
$digestChannel = (string)($digestPrefs['channel'] ?? 'email');
$digestMinSeverity = (string)($digestPrefs['min_severity'] ?? 'medium');
$digestScopeMode = (string)($digestPrefs['scope_mode'] ?? 'all');
$digestOnlyActionable = !empty($digestPrefs['only_actionable_unacked']);
$digestIncludeKev = array_key_exists('include_kev', $digestPrefs) ? !empty($digestPrefs['include_kev']) : true;
$digestIncludeMaintenance = array_key_exists('include_maintenance', $digestPrefs) ? !empty($digestPrefs['include_maintenance']) : true;
$digestSkipIfEmpty = array_key_exists('skip_if_empty', $digestPrefs) ? !empty($digestPrefs['skip_if_empty']) : true;
$digestSeverityLabels = [
    'info' => $t('Info'),
    'low' => $t('Bassa'),
    'medium' => $t('Media'),
    'high' => $t('Alta'),
    'critical' => $t('Critica'),
];
$digestScopeLabels = [
    'all' => $t('Tutti gli host'),
    'critical' => $t('Host critici/importanti'),
    'assigned' => $t('Solo host assegnati'),
];
$formatDigestDate = static function ($raw): string {
    $value = trim((string)($raw ?? ''));
    if ($value === '') {
        return '—';
    }
    try {
        $dt = (new DateTimeImmutable($value, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('UTC'));
    } catch (Throwable $exc) {
        return str_replace('T', ' ', $value);
    }
    return $dt->format('Y-m-d H:i') . ' UTC';
};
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

  <div class="card digest-card" id="dailyDigest">
    <div class="section-header-between">
      <div>
        <h3 style="margin:0;"><?= $esc($t('Daily Digest')) ?></h3>
        <p class="muted" style="margin:4px 0 0;">
          <?= $esc($t('Riassunto giornaliero opt-in degli eventi significativi, filtrato in base alle tue autorizzazioni e al tuo fuso orario.')) ?>
        </p>
      </div>
      <span class="badge <?= $digestEnabled ? 'badge-up' : '' ?>">
        <?= $esc($digestEnabled ? $t('Abilitato') : $t('Disabilitato')) ?>
      </span>
    </div>

    <?php if (!$digestSmtpConfigured): ?>
      <div class="alert alert-warn">
        <?= $esc($t('SMTP non configurato nel backend: l\'invio del digest e del test non è disponibile finché i parametri SMTP non vengono completati nel .env.')) ?>
        <?php if (!empty($digestSmtp['errors']) && is_array($digestSmtp['errors'])): ?>
          <span class="muted">(<?= $esc(implode(', ', array_map('strval', $digestSmtp['errors']))) ?>)</span>
        <?php endif; ?>
      </div>
    <?php endif; ?>

    <form method="post" class="digest-form" autocomplete="off">
      <input type="hidden" name="pref_action" value="update_digest">
      <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
      <div class="digest-enable-row">
        <label class="checkbox-inline">
          <input type="checkbox" name="digest_enabled" value="1" class="checkbox-auto" <?= $digestEnabled ? 'checked' : '' ?>>
          <span><?= $esc($t('Abilita Daily Digest')) ?></span>
        </label>
        <span class="muted"><?= $esc($t('Disattivato di default: nessuna email viene inviata finché non lo abiliti.')) ?></span>
      </div>
      <div class="grid-2">
        <label><?= $esc($t('Orario di consegna')) ?>
          <input type="time" name="delivery_time" value="<?= $esc($digestDeliveryTime) ?>" required>
        </label>
        <label><?= $esc($t('Fuso orario')) ?>
          <input type="text" name="timezone" value="<?= $esc($digestTimezone) ?>" list="digestTimezoneList" maxlength="64" required placeholder="UTC / Europe/Rome">
          <datalist id="digestTimezoneList">
            <option value="UTC"></option>
            <option value="Europe/Rome"></option>
            <option value="Europe/London"></option>
            <option value="Europe/Berlin"></option>
            <option value="America/New_York"></option>
            <option value="Asia/Tokyo"></option>
          </datalist>
        </label>
        <label><?= $esc($t('Canale')) ?>
          <select name="channel">
            <option value="email" <?= $digestChannel === 'email' ? 'selected' : '' ?>><?= $esc($t('Email')) ?></option>
          </select>
        </label>
        <label><?= $esc($t('Severità minima')) ?>
          <select name="min_severity">
            <?php foreach ($digestSeverityLabels as $sevKey => $sevLabel): ?>
              <option value="<?= $esc($sevKey) ?>" <?= $digestMinSeverity === $sevKey ? 'selected' : '' ?>><?= $esc($sevLabel) ?></option>
            <?php endforeach; ?>
          </select>
        </label>
        <label><?= $esc($t('Perimetro')) ?>
          <select name="scope_mode">
            <?php foreach ($digestScopeLabels as $scopeKey => $scopeLabel): ?>
              <option value="<?= $esc($scopeKey) ?>" <?= $digestScopeMode === $scopeKey ? 'selected' : '' ?>><?= $esc($scopeLabel) ?></option>
            <?php endforeach; ?>
          </select>
        </label>
      </div>
      <div class="checkbox-wrap digest-checkboxes">
        <label class="checkbox-inline">
          <input type="checkbox" name="only_actionable_unacked" value="1" class="checkbox-auto" <?= $digestOnlyActionable ? 'checked' : '' ?>>
          <span><?= $esc($t('Solo eventi Actionable Unacked')) ?></span>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" name="include_kev" value="1" class="checkbox-auto" <?= $digestIncludeKev ? 'checked' : '' ?>>
          <span><?= $esc($t('Includi esposizioni KEV')) ?></span>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" name="include_maintenance" value="1" class="checkbox-auto" <?= $digestIncludeMaintenance ? 'checked' : '' ?>>
          <span><?= $esc($t('Includi finestre di manutenzione')) ?></span>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" name="skip_if_empty" value="1" class="checkbox-auto" <?= $digestSkipIfEmpty ? 'checked' : '' ?>>
          <span><?= $esc($t('Non inviare se vuoto')) ?></span>
        </label>
      </div>
      <div class="modal-actions digest-actions">
        <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Daily Digest')) ?></button>
      </div>
    </form>

    <div class="digest-test-row">
      <form method="post" class="inline-form"
            data-confirm="<?= $esc($t('Inviare un Daily Digest di test al tuo indirizzo email?')) ?>">
        <input type="hidden" name="pref_action" value="test_digest">
        <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
        <button type="submit" class="btn" <?= $digestSmtpConfigured ? '' : 'disabled' ?>>
          <?= $esc($t('Invia digest di test')) ?>
        </button>
      </form>
      <span class="muted"><?= $esc($t('Rate-limited; viene inviato solo se SMTP è configurato.')) ?></span>
    </div>

    <div class="digest-status-grid">
      <div>
        <span class="hdt-kpi-label"><?= $esc($t('Ultima consegna')) ?></span>
        <?php if (is_array($digestLastDelivery)): ?>
          <span class="badge <?= ($digestLastDelivery['status'] ?? '') === 'sent' ? 'badge-up' : (($digestLastDelivery['status'] ?? '') === 'failed' ? 'badge-down' : '') ?>">
            <?= $esc((string)($digestLastDelivery['status'] ?? '')) ?>
          </span>
          <span class="tabular-nums muted"><?= $esc((string)($digestLastDelivery['digest_date'] ?? '')) ?></span>
          <?php if (!empty($digestLastDelivery['error_message'])): ?>
            <div class="muted digest-error-text"><?= $esc((string)$digestLastDelivery['error_message']) ?></div>
          <?php endif; ?>
        <?php else: ?>
          <span class="muted">—</span>
        <?php endif; ?>
      </div>
      <div>
        <span class="hdt-kpi-label"><?= $esc($t('Ultimo test')) ?></span>
        <?php if (is_array($digestLastTest)): ?>
          <span class="badge <?= ($digestLastTest['status'] ?? '') === 'sent' ? 'badge-up' : 'badge-down' ?>">
            <?= $esc((string)($digestLastTest['status'] ?? '')) ?>
          </span>
          <span class="tabular-nums muted"><?= $esc($formatDigestDate($digestLastTest['created_at'] ?? null)) ?></span>
          <?php if (!empty($digestLastTest['error'])): ?>
            <div class="muted digest-error-text"><?= $esc((string)$digestLastTest['error']) ?></div>
          <?php endif; ?>
        <?php else: ?>
          <span class="muted">—</span>
        <?php endif; ?>
      </div>
    </div>
  </div>
<?php endif; ?>
<script src="/js/preferences.js" defer></script>
