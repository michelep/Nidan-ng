<?php
/**
 * Campi condivisi per le modali Crea/Modifica Finestra di Manutenzione.
 */

declare(strict_types=1);

if (!function_exists('nidan_render_maintenance_fields')) {
    function nidan_render_maintenance_fields(array $opts): void
    {
        $prefix = preg_replace('/[^a-zA-Z0-9_-]/', '', (string)($opts['prefix'] ?? 'mw')) ?: 'mw';
        $networks = is_array($opts['networks'] ?? null) ? $opts['networks'] : [];
        $sites = is_array($opts['sites'] ?? null) ? $opts['sites'] : [];
        $changes = is_array($opts['changes'] ?? null) ? $opts['changes'] : [];
        $values = is_array($opts['values'] ?? null) ? $opts['values'] : [];
        $t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
        $esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        $val = static function (string $key, string $default = '') use ($values): string {
            if (!array_key_exists($key, $values) || $values[$key] === null) {
                return $default;
            }
            return (string)$values[$key];
        };
        $scopeType = $val('scope_type', 'global');
        $scopeId = (int)($values['scope_id'] ?? 0);
        $changeRequestId = (int)($values['change_request_id'] ?? 0);
        $toLocalInput = static function (string $raw): string {
            $value = trim($raw);
            if ($value === '') {
                return '';
            }
            $value = str_replace(' ', 'T', $value);
            if (preg_match('/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})/', $value, $m)) {
                return $m[1];
            }
            return $value;
        };
        $startsAt = $toLocalInput($val('starts_at'));
        $endsAt = $toLocalInput($val('ends_at'));
        $isActive = array_key_exists('is_active', $values) ? !empty($values['is_active']) : true;
        $suppressNotifications = array_key_exists('suppress_notifications', $values)
            ? !empty($values['suppress_notifications'])
            : true;
        $suppressAck = array_key_exists('suppress_ack_actionable', $values)
            ? !empty($values['suppress_ack_actionable'])
            : true;
        ?>
        <div class="grid-2">
          <label><?= $esc($t('Nome finestra')) ?>
            <input type="text" name="name" required maxlength="150" value="<?= $esc($val('name')) ?>"
                   placeholder="<?= $esc($t('es. Manutenzione firewall')) ?>" data-mw-field="name">
          </label>
          <label><?= $esc($t('Perimetro')) ?>
            <select name="scope_type" required data-mw-field="scope_type">
              <?php foreach ([
                  'global' => $t('Globale'),
                  'host' => $t('Nodo'),
                  'network' => $t('Rete'),
                  'site' => $t('Sito'),
                  'change_request' => $t('Change Request'),
              ] as $typeValue => $typeLabel): ?>
                <option value="<?= $esc($typeValue) ?>" <?= $scopeType === $typeValue ? 'selected' : '' ?>>
                  <?= $esc($typeLabel) ?>
                </option>
              <?php endforeach; ?>
            </select>
          </label>
        </div>
        <label><?= $esc($t('Motivo (opzionale)')) ?>
          <textarea name="reason" rows="2" data-mw-field="reason"
                    placeholder="<?= $esc($t('Descrizione sintetica dell\'intervento')) ?>"><?= $esc($val('reason')) ?></textarea>
        </label>

        <div class="mw-scope-fields">
          <div data-scope-target="host">
            <label><?= $esc($t('ID Nodo')) ?>
              <input type="number" min="1" name="host_id" data-mw-field="host_id"
                     value="<?= $scopeType === 'host' && $scopeId > 0 ? $scopeId : '' ?>"
                     placeholder="<?= $esc($t('ID numerico del nodo')) ?>">
            </label>
          </div>
          <div data-scope-target="network">
            <label><?= $esc($t('Rete target')) ?>
              <select name="network_id" data-mw-field="network_id">
                <option value=""><?= $esc($t('— Seleziona rete —')) ?></option>
                <?php foreach ($networks as $net): ?>
                  <?php $netId = (int)($net['id'] ?? 0); ?>
                  <option value="<?= $netId ?>" <?= $scopeType === 'network' && $scopeId === $netId ? 'selected' : '' ?>>
                    <?= $esc((string)($net['name'] ?? '') . ' (' . (string)($net['cidr'] ?? '') . ')') ?>
                  </option>
                <?php endforeach; ?>
              </select>
            </label>
          </div>
          <div data-scope-target="site">
            <label><?= $esc($t('Sito target')) ?>
              <select name="site_id" data-mw-field="site_id">
                <option value=""><?= $esc($t('— Seleziona sito —')) ?></option>
                <?php foreach ($sites as $site): ?>
                  <?php $siteId = (int)($site['id'] ?? 0); ?>
                  <option value="<?= $siteId ?>" <?= $scopeType === 'site' && $scopeId === $siteId ? 'selected' : '' ?>>
                    <?= $esc((string)($site['name'] ?? '')) ?>
                  </option>
                <?php endforeach; ?>
              </select>
            </label>
          </div>
          <div data-scope-target="change_request">
            <label><?= $esc($t('Change Request')) ?>
              <select name="change_request_id" data-mw-field="change_request_id">
                <option value=""><?= $esc($t('— Seleziona Change Request —')) ?></option>
                <?php foreach ($changes as $change): ?>
                  <?php $changeId = (int)($change['id'] ?? 0); ?>
                  <option value="<?= $changeId ?>" <?= $changeRequestId === $changeId ? 'selected' : '' ?>>
                    <?= $esc((string)($change['code'] ?? '') . ' — ' . (string)($change['title'] ?? '')) ?>
                  </option>
                <?php endforeach; ?>
              </select>
            </label>
          </div>
        </div>

        <div class="grid-2">
          <label><?= $esc($t('Inizio (UTC)')) ?>
            <input type="datetime-local" name="starts_at" required value="<?= $esc($startsAt) ?>"
                   data-mw-field="starts_at" aria-describedby="<?= $esc($prefix) ?>-time-error">
          </label>
          <label><?= $esc($t('Fine (UTC)')) ?>
            <input type="datetime-local" name="ends_at" required value="<?= $esc($endsAt) ?>"
                   data-mw-field="ends_at" aria-describedby="<?= $esc($prefix) ?>-time-error">
          </label>
        </div>
        <div class="alert alert-err" id="<?= $esc($prefix) ?>-time-error" data-mw-time-error role="alert" hidden></div>

        <fieldset class="form-fieldset">
          <legend><?= $esc($t('Comportamento in finestra')) ?></legend>
          <div class="checkbox-wrap">
            <label class="checkbox-inline">
              <input type="checkbox" name="is_active" value="1" class="checkbox-auto" data-mw-field="is_active" <?= $isActive ? 'checked' : '' ?>>
              <span><?= $esc($t('Finestra attiva')) ?></span>
            </label>
            <label class="checkbox-inline">
              <input type="checkbox" name="suppress_notifications" value="1" class="checkbox-auto" data-mw-field="suppress_notifications" <?= $suppressNotifications ? 'checked' : '' ?>>
              <span><?= $esc($t('Sopprimi notifiche e webhook')) ?></span>
            </label>
            <label class="checkbox-inline">
              <input type="checkbox" name="suppress_ack_actionable" value="1" class="checkbox-auto" data-mw-field="suppress_ack_actionable" <?= $suppressAck ? 'checked' : '' ?>>
              <span><?= $esc($t('Declassa ACK actionable')) ?></span>
            </label>
          </div>
        </fieldset>
        <?php
    }
}
