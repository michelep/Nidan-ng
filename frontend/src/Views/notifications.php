<?php
/**
 * Vista di gestione dei canali di notifica di Nidan-ng (mail, Telegram, webhook).
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteNotifications = !empty($perms['notifications']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;

$criticalityLabels = [
    'critical' => 'Critico',
    'important' => 'Importante',
    'relevant' => 'Rilevante',
    'normal' => 'Normale',
    'negligible' => 'Trascurabile',
];
$defaultCriticalityLevels = ['critical', 'important'];
$defaultMinSeverity = 'info';
$defaultDeliveryMode = 'realtime';
$severityOptions = ['info' => 'Info', 'low' => 'Low', 'medium' => 'Medium', 'high' => 'High', 'critical' => 'Critical'];
$deliveryOptions = ['realtime' => 'Realtime', 'digest_15m' => 'Digest 15m', 'digest_1h' => 'Digest 1h'];
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);

$parseCriticalityLevels = static function (array $source) use ($criticalityLabels): array {
    $raw = $source['criticality_levels'] ?? [];
    if (!is_array($raw)) {
        $raw = [$raw];
    }
    $selected = [];
    foreach (array_keys($criticalityLabels) as $level) {
        if (in_array($level, $raw, true)) {
            $selected[] = $level;
        }
    }
    return $selected;
};

$parseMinSeverity = static function (array $source) use ($severityOptions, $defaultMinSeverity): string {
    $value = strtolower(trim((string)($source['min_severity'] ?? $defaultMinSeverity)));
    return array_key_exists($value, $severityOptions) ? $value : $defaultMinSeverity;
};

$parseDeliveryMode = static function (array $source) use ($deliveryOptions, $defaultDeliveryMode): string {
    $value = strtolower(trim((string)($source['delivery_mode'] ?? $defaultDeliveryMode)));
    return array_key_exists($value, $deliveryOptions) ? $value : $defaultDeliveryMode;
};

$buildChannelConfig = static function (string $channelType, array $source, array $criticalityLevels, string $minSeverity, string $deliveryMode): array {
    if ($channelType === 'mail') {
        $config = [
            'smtp_host' => trim((string)($source['smtp_host'] ?? '')),
            'smtp_port' => (int)($source['smtp_port'] ?? 587),
            'encryption' => (string)($source['encryption'] ?? 'starttls'),
            'smtp_user' => trim((string)($source['smtp_user'] ?? '')),
            'smtp_password' => (string)($source['smtp_password'] ?? ''),
            'from_address' => trim((string)($source['from_address'] ?? '')),
            'to_addresses' => trim((string)($source['to_addresses'] ?? '')),
        ];
    } elseif ($channelType === 'telegram') {
        $config = [
            'bot_token' => trim((string)($source['bot_token'] ?? '')),
            'chat_id' => trim((string)($source['chat_id'] ?? '')),
        ];
    } else {
        $config = [
            'url' => trim((string)($source['url'] ?? '')),
            'secret' => trim((string)($source['secret'] ?? '')),
        ];
    }
    $config['criticality_levels'] = $criticalityLevels;
    $config['override_high_severity'] = isset($source['override_high_severity']);
    $config['override_mass_anomaly'] = isset($source['override_mass_anomaly']);
    $config['min_severity'] = $minSeverity;
    $config['delivery_mode'] = $deliveryMode;
    return $config;
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');

    if (!$canWriteNotifications) {
        $flashError = 'Non hai i permessi di scrittura sui canali di notifica.';
    } elseif ($action === 'create_channel') {
        $name = trim((string)($_POST['name'] ?? ''));
        $channelType = (string)($_POST['channel_type'] ?? 'mail');
        $isActive = isset($_POST['is_active']);
        $criticalityLevels = $parseCriticalityLevels($_POST);
        $minSeverity = $parseMinSeverity($_POST);
        $deliveryMode = $parseDeliveryMode($_POST);
        $overrideHigh = isset($_POST['override_high_severity']);

        if (!in_array($channelType, ['mail', 'telegram', 'webhook'], true)) {
            $flashError = 'Tipo canale non valido.';
            $activeModal = 'modal-new-channel';
        } elseif ($name === '') {
            $flashError = 'Il nome del canale è obbligatorio.';
            $activeModal = 'modal-new-channel';
        } elseif (!$criticalityLevels) {
            $flashError = 'Seleziona almeno un livello di criticità.';
            $activeModal = 'modal-new-channel';
        } else {
            $config = $buildChannelConfig($channelType, $_POST, $criticalityLevels, $minSeverity, $deliveryMode);
            $res = $api->request('POST', 'notifications/channels', [
                'name' => $name,
                'channel_type' => $channelType,
                'is_active' => $isActive,
                'config' => $config,
                'allowed_criticalities' => $criticalityLevels,
                'min_severity' => $minSeverity,
                'include_high_sev_override' => $overrideHigh,
                'delivery_mode' => $deliveryMode,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = "Canale di notifica '{$name}' creato.";
            } else {
                $flashError = 'Errore creazione canale: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = 'modal-new-channel';
            }
        }
    } elseif ($action === 'update_channel') {
        $channelId = (int)($_POST['channel_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $channelType = (string)($_POST['channel_type'] ?? '');
        $isActive = isset($_POST['is_active']);
        $criticalityLevels = $parseCriticalityLevels($_POST);
        $minSeverity = $parseMinSeverity($_POST);
        $deliveryMode = $parseDeliveryMode($_POST);
        $overrideHigh = isset($_POST['override_high_severity']);
        $editModal = $channelId > 0 ? 'modal-edit-channel-' . $channelId : 'modal-new-channel';

        if ($channelId <= 0 || $name === '' || !in_array($channelType, ['mail', 'telegram', 'webhook'], true)) {
            $flashError = 'Dati canale non validi.';
            $activeModal = $editModal;
        } elseif (!$criticalityLevels) {
            $flashError = 'Seleziona almeno un livello di criticità.';
            $activeModal = $editModal;
        } else {
            $config = $buildChannelConfig($channelType, $_POST, $criticalityLevels, $minSeverity, $deliveryMode);
            $res = $api->request('PATCH', "notifications/channels/{$channelId}", [
                'name' => $name,
                'is_active' => $isActive,
                'config' => $config,
                'allowed_criticalities' => $criticalityLevels,
                'min_severity' => $minSeverity,
                'include_high_sev_override' => $overrideHigh,
                'delivery_mode' => $deliveryMode,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = 'Canale di notifica aggiornato.';
            } else {
                $flashError = 'Errore aggiornamento canale: ' . (string)($res['error'] ?? 'errore sconosciuto');
                $activeModal = $editModal;
            }
        }
    } elseif ($action === 'toggle_channel') {
        $channelId = (int)($_POST['channel_id'] ?? 0);
        $targetActive = ((string)($_POST['target_active'] ?? '0')) === '1';
        if ($channelId > 0) {
            $res = $api->request('PATCH', "notifications/channels/{$channelId}", ['is_active' => $targetActive]);
            if (!empty($res['ok'])) {
                $flashSuccess = $targetActive ? 'Canale attivato.' : 'Canale disattivato.';
            } else {
                $flashError = 'Errore aggiornamento canale: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($action === 'delete_channel') {
        $channelId = (int)($_POST['channel_id'] ?? 0);
        if ($channelId > 0) {
            $res = $api->request('DELETE', "notifications/channels/{$channelId}");
            if (!empty($res['ok'])) {
                $flashSuccess = 'Canale di notifica eliminato.';
            } else {
                $flashError = 'Errore eliminazione canale: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($action === 'test_channel') {
        $channelId = (int)($_POST['channel_id'] ?? 0);
        if ($channelId > 0) {
            $res = $api->request('POST', "notifications/channels/{$channelId}/test");
            if (!empty($res['ok']) && !empty($res['data']['ok'])) {
                $flashSuccess = 'Notifica di test inviata.';
            } else {
                $detail = $res['data']['error'] ?? ($res['error'] ?? 'errore sconosciuto');
                $flashError = 'Test notifica fallito: ' . (string)$detail;
            }
        }
    }
}

$channelsRes = $api->request('GET', 'notifications/channels');
$channels = (!empty($channelsRes['ok']) && is_array($channelsRes['data'])) ? $channelsRes['data'] : [];

$historyRes = $api->request('GET', 'notifications/history?limit=100');
$history = (!empty($historyRes['ok']) && is_array($historyRes['data'])) ? $historyRes['data'] : [];

$typeLabels = ['mail' => 'Email', 'telegram' => 'Telegram', 'webhook' => 'Webhook'];
$filterHintText = $t("La notifica invia un avviso sul canale; l'ACK obbligatorio è il debito operativo in dashboard per i nodi ad alta criticità.");

$renderChannelConfigFields = function (string $channelType, array $cfg = [], array $flags = []) use ($esc, $t): void {
    $hasPassword = !empty($flags['has_password']);
    $hasToken = !empty($flags['has_token']);
    $hasSecret = !empty($flags['has_secret']);

    if ($channelType === 'mail') {
        $recipients = $cfg['to_addresses'] ?? '';
        if (is_array($recipients)) {
            $recipients = implode(', ', array_map('strval', $recipients));
        }
        ?>
        <div class="grid-2">
          <label>SMTP Host
            <input type="text" name="smtp_host" value="<?= $esc((string)($cfg['smtp_host'] ?? '')) ?>" placeholder="smtp.example.com">
          </label>
          <label>SMTP Porta
            <input type="number" name="smtp_port" value="<?= (int)($cfg['smtp_port'] ?? 587) ?>" min="1" max="65535">
          </label>
          <label>Cifratura
            <select name="encryption">
              <?php foreach (['starttls' => 'STARTTLS', 'ssl' => 'SSL/TLS', 'none' => 'Nessuna'] as $encValue => $encLabel): ?>
                <option value="<?= $esc($encValue) ?>" <?= ((string)($cfg['encryption'] ?? 'starttls')) === $encValue ? 'selected' : '' ?>><?= $esc($encLabel) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>SMTP Utente
            <input type="text" name="smtp_user" value="<?= $esc((string)($cfg['smtp_user'] ?? '')) ?>" autocomplete="off">
          </label>
          <label>SMTP Password
            <input type="password" name="smtp_password" autocomplete="new-password"
                   placeholder="<?= $hasPassword ? $esc($t('Lascia vuoto per mantenere la password attuale')) : '' ?>">
          </label>
          <label>Mittente (From)
            <input type="email" name="from_address" value="<?= $esc((string)($cfg['from_address'] ?? '')) ?>" placeholder="nidan@example.com">
          </label>
          <label>Destinatari (separati da virgola)
            <input type="text" name="to_addresses" value="<?= $esc((string)$recipients) ?>" placeholder="soc@example.com, ops@example.com">
          </label>
        </div>
        <?php
    } elseif ($channelType === 'telegram') {
        ?>
        <div class="grid-2">
          <label>Bot Token
            <input type="text" name="bot_token" value="" autocomplete="off"
                   placeholder="<?= $hasToken ? $esc($t('Lascia vuoto per mantenere il token attuale')) : '' ?>">
          </label>
          <label>Chat ID
            <input type="text" name="chat_id" value="<?= $esc((string)($cfg['chat_id'] ?? '')) ?>">
          </label>
        </div>
        <?php
    } else {
        ?>
        <div class="grid-2">
          <label>URL Webhook
            <input type="url" name="url" value="<?= $esc((string)($cfg['url'] ?? '')) ?>" placeholder="https://example.com/hook">
          </label>
          <label>Secret (opzionale)
            <input type="text" name="secret" value="" autocomplete="off"
                   placeholder="<?= $hasSecret ? $esc($t('Lascia vuoto per mantenere il secret attuale')) : '' ?>">
          </label>
        </div>
        <?php
    }
};

$renderCriticalityFilters = function (array $selectedLevels, bool $overrideHigh, bool $overrideMass, string $minSeverity, string $deliveryMode) use ($criticalityLabels, $severityOptions, $deliveryOptions, $esc, $t, $filterHintText): void {
    ?>
    <fieldset class="form-fieldset">
      <legend><?= $esc($t('Criticità nodo abilitate')) ?></legend>
      <div class="checkbox-wrap">
        <?php foreach ($criticalityLabels as $level => $label): ?>
          <label class="checkbox-inline">
            <input type="checkbox" name="criticality_levels[]" value="<?= $esc((string)$level) ?>" class="checkbox-auto"
                   <?= in_array($level, $selectedLevels, true) ? 'checked' : '' ?>>
            <span><?= $esc($label) ?></span>
          </label>
        <?php endforeach; ?>
      </div>
      <div class="grid-2" style="margin-top:10px;">
        <label><?= $esc($t('Severità minima')) ?>
          <select name="min_severity">
            <?php foreach ($severityOptions as $sevValue => $sevLabel): ?>
              <option value="<?= $esc($sevValue) ?>" <?= $minSeverity === $sevValue ? 'selected' : '' ?>><?= $esc($sevLabel) ?></option>
            <?php endforeach; ?>
          </select>
        </label>
        <label title="<?= $esc($t('Digest non ancora schedulato: fallback immediato in modalità realtime.')) ?>"><?= $esc($t('Modalità di consegna')) ?>
          <select name="delivery_mode">
            <?php foreach ($deliveryOptions as $delValue => $delLabel): ?>
              <option value="<?= $esc($delValue) ?>" <?= $deliveryMode === $delValue ? 'selected' : '' ?>><?= $esc($delLabel) ?></option>
            <?php endforeach; ?>
          </select>
        </label>
      </div>
      <div class="checkbox-wrap" style="margin-top:8px;">
        <label class="checkbox-inline">
          <input type="checkbox" name="override_high_severity" value="1" class="checkbox-auto" <?= $overrideHigh ? 'checked' : '' ?>>
          <span><?= $esc($t('Includi override alta gravità / sicurezza')) ?></span>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" name="override_mass_anomaly" value="1" class="checkbox-auto" <?= $overrideMass ? 'checked' : '' ?>>
          <span><?= $esc($t('Includi override anomalie di massa')) ?></span>
        </label>
      </div>
      <p class="form-hint muted" title="<?= $esc($filterHintText) ?>">
        <i class="fa-solid fa-circle-info" aria-hidden="true"></i>
        <span><?= $esc($filterHintText) ?></span>
      </p>
    </fieldset>
    <?php
};
?>
<div id="notificationsPage" data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>">

<?php if ($canWriteNotifications): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-channel">Nuovo Canale di Notifica</button>
</div>

<dialog id="modal-new-channel" class="modal" aria-labelledby="modal-new-channel-title">
  <div class="modal-header">
    <h3 id="modal-new-channel-title">Nuovo Canale di Notifica</h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <form method="post" class="modal-body">
    <input type="hidden" name="action" value="create_channel">
    <div class="grid-2">
      <label>Nome
        <input type="text" name="name" required maxlength="150" placeholder="es. Team SOC">
      </label>
      <label>Tipo canale
        <select name="channel_type" id="channelTypeSelect">
          <option value="mail">Email (SMTP)</option>
          <option value="telegram">Telegram</option>
          <option value="webhook">Webhook</option>
        </select>
      </label>
      <label class="checkbox-inline">
        <input type="checkbox" name="is_active" value="1" checked class="checkbox-auto">
        <span>Attivo</span>
      </label>
    </div>

    <div data-channel-type="mail">
      <?php $renderChannelConfigFields('mail', []); ?>
    </div>
    <div data-channel-type="telegram">
      <?php $renderChannelConfigFields('telegram', []); ?>
    </div>
    <div data-channel-type="webhook">
      <?php $renderChannelConfigFields('webhook', []); ?>
    </div>

    <?php $renderCriticalityFilters($defaultCriticalityLevels, false, false, $defaultMinSeverity, $defaultDeliveryMode); ?>

    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Annulla</button>
      <button type="submit" class="btn btn-primary">Crea Canale</button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2>Canali di Notifica</h2>
  <p class="muted">Canali utilizzabili come azione al superamento della soglia di fallimento di un monitor. I filtri per criticità decidono per quali nodi il canale riceve notifiche.</p>
  <table>
    <thead>
      <tr>
        <th>Nome</th>
        <th>Tipo</th>
        <th>Criticità</th>
        <th>Stato</th>
        <th>Ultimo invio</th>
        <?php if ($canWriteNotifications): ?><th>Azioni</th><?php endif; ?>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($channels as $ch): ?>
        <?php
          $chId = (int)($ch['id'] ?? 0);
          $isActive = !empty($ch['is_active']);
          $ctype = (string)($ch['channel_type'] ?? '');
          $lastStatus = (string)($ch['last_status'] ?? '');
          $lastRaw = (string)($ch['last_triggered_at'] ?? '');
          $lastAt = $lastRaw !== '' ? str_replace('T', ' ', substr($lastRaw, 0, 19)) : '';
          $channelConfig = is_array($ch['config'] ?? null) ? $ch['config'] : [];
          $channelLevelsRaw = $ch['allowed_criticalities'] ?? $ch['criticality_levels'] ?? $channelConfig['criticality_levels'] ?? $defaultCriticalityLevels;
          $channelLevels = is_array($channelLevelsRaw) ? $channelLevelsRaw : $defaultCriticalityLevels;
          if (!$channelLevels) {
              $channelLevels = $defaultCriticalityLevels;
          }
          $overrideHigh = !empty($ch['include_high_sev_override'] ?? $ch['override_high_severity'] ?? $channelConfig['override_high_severity'] ?? false);
          $overrideMass = !empty($ch['override_mass_anomaly'] ?? $channelConfig['override_mass_anomaly'] ?? false);
          $channelMinSeverity = (string)($ch['min_severity'] ?? $channelConfig['min_severity'] ?? $defaultMinSeverity);
          $channelDeliveryMode = (string)($ch['delivery_mode'] ?? $channelConfig['delivery_mode'] ?? $defaultDeliveryMode);
        ?>
        <tr>
          <td><strong><?= $esc((string)($ch['name'] ?? '')) ?></strong></td>
          <td><span class="badge"><?= $esc($typeLabels[$ctype] ?? $ctype) ?></span></td>
          <td>
            <div class="badge-wrap">
              <?php foreach ($channelLevels as $level): ?>
                <span class="badge"><?= $esc($criticalityLabels[$level] ?? (string)$level) ?></span>
              <?php endforeach; ?>
              <span class="badge"><?= $esc($t('Severità minima')) ?>: <?= $esc(strtoupper($channelMinSeverity)) ?></span>
              <span class="badge"><?= $esc($channelDeliveryMode) ?></span>
              <?php if ($overrideHigh): ?>
                <span class="badge badge-up"><?= $esc($t('Override alta gravità')) ?></span>
              <?php endif; ?>
              <?php if ($overrideMass): ?>
                <span class="badge badge-up"><?= $esc($t('Override anomalie di massa')) ?></span>
              <?php endif; ?>
            </div>
          </td>
          <td>
            <span class="badge <?= $isActive ? 'badge-up' : 'badge-down' ?>">
              <?= $isActive ? 'Attivo' : 'Disattivo' ?>
            </span>
          </td>
          <td class="muted">
            <?php if ($lastAt !== ''): ?>
              <?= $esc($lastAt) ?>
              <div><?= $esc($lastStatus !== '' ? $lastStatus : '-') ?></div>
              <?php if (!empty($ch['last_error'])): ?>
                <div class="muted"><?= $esc((string)$ch['last_error']) ?></div>
              <?php endif; ?>
            <?php else: ?>
              —
            <?php endif; ?>
          </td>
          <?php if ($canWriteNotifications): ?>
            <td>
              <div class="action-group">
                <button type="button" class="btn btn-sm" data-open-modal="modal-edit-channel-<?= $chId ?>"
                        title="Modifica" aria-label="Modifica">
                  <i class="fa-solid fa-pen" aria-hidden="true"></i>
                </button>
                <form method="post" class="inline-form">
                  <input type="hidden" name="action" value="test_channel">
                  <input type="hidden" name="channel_id" value="<?= $chId ?>">
                  <button type="submit" class="btn btn-sm">Test</button>
                </form>
                <form method="post" class="inline-form">
                  <input type="hidden" name="action" value="toggle_channel">
                  <input type="hidden" name="channel_id" value="<?= $chId ?>">
                  <input type="hidden" name="target_active" value="<?= $isActive ? '0' : '1' ?>">
                  <button type="submit" class="btn btn-sm"><?= $isActive ? 'Disattiva' : 'Attiva' ?></button>
                </form>
                <form method="post" class="inline-form">
                  <input type="hidden" name="action" value="delete_channel">
                  <input type="hidden" name="channel_id" value="<?= $chId ?>">
                  <button type="submit" class="btn btn-sm btn-danger">Elimina</button>
                </form>
              </div>
            </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      <?php if (!$channels): ?>
        <tr><td colspan="<?= $canWriteNotifications ? 6 : 5 ?>" class="muted">Nessun canale di notifica configurato.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

<?php if ($canWriteNotifications && $channels): ?>
  <?php foreach ($channels as $ch): ?>
    <?php
      $chId = (int)($ch['id'] ?? 0);
      $chName = (string)($ch['name'] ?? '');
      $ctype = (string)($ch['channel_type'] ?? 'mail');
      $chActive = !empty($ch['is_active']);
      $channelConfig = is_array($ch['config'] ?? null) ? $ch['config'] : [];
      $selectedRaw = $ch['allowed_criticalities'] ?? $ch['criticality_levels'] ?? $channelConfig['criticality_levels'] ?? $defaultCriticalityLevels;
      $selectedLevels = is_array($selectedRaw) ? $selectedRaw : $defaultCriticalityLevels;
      if (!$selectedLevels) {
          $selectedLevels = $defaultCriticalityLevels;
      }
      $overrideHigh = !empty($ch['include_high_sev_override'] ?? $ch['override_high_severity'] ?? $channelConfig['override_high_severity'] ?? false);
      $overrideMass = !empty($ch['override_mass_anomaly'] ?? $channelConfig['override_mass_anomaly'] ?? false);
      $selectedMinSeverity = (string)($ch['min_severity'] ?? $channelConfig['min_severity'] ?? $defaultMinSeverity);
      $selectedDeliveryMode = (string)($ch['delivery_mode'] ?? $channelConfig['delivery_mode'] ?? $defaultDeliveryMode);
    ?>
    <dialog id="modal-edit-channel-<?= $chId ?>" class="modal" aria-labelledby="modal-edit-channel-title-<?= $chId ?>">
      <div class="modal-header">
        <h3 id="modal-edit-channel-title-<?= $chId ?>">Modifica Canale di Notifica</h3>
        <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
      </div>
      <form method="post" class="modal-body">
        <input type="hidden" name="action" value="update_channel">
        <input type="hidden" name="channel_id" value="<?= $chId ?>">
        <input type="hidden" name="channel_type" value="<?= $esc($ctype) ?>">
        <div class="grid-2">
          <label>Nome
            <input type="text" name="name" value="<?= $esc($chName) ?>" required maxlength="150">
          </label>
          <label class="checkbox-inline" style="align-self:end; margin-bottom:12px;">
            <input type="checkbox" name="is_active" value="1" class="checkbox-auto" <?= $chActive ? 'checked' : '' ?>>
            <span>Attivo</span>
          </label>
        </div>
        <?php $renderChannelConfigFields($ctype, $channelConfig, [
            'has_password' => !empty($ch['has_password']),
            'has_token' => !empty($ch['has_token']),
            'has_secret' => !empty($ch['has_secret']),
        ]); ?>
        <?php $renderCriticalityFilters($selectedLevels, $overrideHigh, $overrideMass, $selectedMinSeverity, $selectedDeliveryMode); ?>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal>Annulla</button>
          <button type="submit" class="btn btn-primary">Salva Modifiche</button>
        </div>
      </form>
    </dialog>
  <?php endforeach; ?>
<?php endif; ?>

<div class="card">
  <h2>Storico Notifiche</h2>
  <p class="muted">Ultime notifiche inviate (monitor e test).</p>
  <table>
    <thead>
      <tr>
        <th>Data / Ora</th>
        <th>Canale</th>
        <th>Origine</th>
        <th>Host</th>
        <th>Oggetto</th>
        <th>Esito</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($history as $hItem): ?>
        <?php
          $createdRaw = (string)($hItem['created_at'] ?? '');
          $createdDisplay = $createdRaw !== '' ? str_replace('T', ' ', substr($createdRaw, 0, 19)) : '-';
          $origin = !empty($hItem['monitor_id']) ? 'Monitor #' . (int)$hItem['monitor_id'] : 'Test';
          $hostText = (string)($hItem['ip_address'] ?? '');
          if (!empty($hItem['hostname'])) {
              $hostText .= ($hostText !== '' ? ' ' : '') . '(' . (string)$hItem['hostname'] . ')';
          }
          if ($hostText === '') {
              $hostText = '—';
          }
          $hType = (string)($hItem['channel_type'] ?? '');
        ?>
        <tr>
          <td class="muted"><?= $esc($createdDisplay) ?></td>
          <td>
            <strong><?= $esc((string)($hItem['channel_name'] ?? '-')) ?></strong>
            <div class="muted"><?= $esc($typeLabels[$hType] ?? $hType) ?></div>
          </td>
          <td><?= $esc($origin) ?></td>
          <td><?= $esc($hostText) ?></td>
          <td><?= $esc((string)($hItem['subject'] ?? '')) ?></td>
          <td>
            <?php
              $hError = (string)($hItem['error'] ?? '');
              $hSuppressed = $hError === 'suppressed_maintenance';
              $hPayload = is_array($hItem['payload_json'] ?? null) ? $hItem['payload_json'] : [];
              $hMaintNames = [];
              foreach ((array)($hPayload['maintenance_windows'] ?? []) as $mw) {
                  if (is_array($mw) && !empty($mw['name'])) {
                      $hMaintNames[] = (string)$mw['name'];
                  }
              }
            ?>
            <span class="badge <?= $hSuppressed ? 'badge-maintenance' : (!empty($hItem['success']) ? 'badge-up' : 'badge-down') ?>">
              <?= $hSuppressed ? $esc($t('Soppressa (manutenzione)')) : (!empty($hItem['success']) ? 'OK' : 'Fallita') ?>
            </span>
            <?php if ($hSuppressed): ?>
              <div class="muted"><?= $esc($hMaintNames ? implode(', ', $hMaintNames) : $t('Finestre di manutenzione')) ?></div>
            <?php elseif (!empty($hItem['error'])): ?>
              <div class="muted"><?= $esc((string)$hItem['error']) ?></div>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$history): ?>
        <tr><td colspan="6" class="muted">Nessuna notifica nello storico.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

</div>
<script src="/js/modals.js" defer></script>
<script src="/js/notifications.js" defer></script>
