<?php
/**
 * Campi condivisi per le modali Crea/Modifica Pianificazione.
 */

declare(strict_types=1);

if (!function_exists('nidan_render_schedule_fields')) {
    function nidan_render_schedule_fields(array $opts): void
    {
        $prefix = preg_replace('/[^a-zA-Z0-9_-]/', '', (string)($opts['prefix'] ?? 'sched')) ?: 'sched';
        $networks = is_array($opts['networks'] ?? null) ? $opts['networks'] : [];
        $values = is_array($opts['values'] ?? null) ? $opts['values'] : [];
        $t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
        $esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        $val = static function (string $key, string $default = '') use ($values): string {
            if (!array_key_exists($key, $values) || $values[$key] === null) {
                return $default;
            }
            return (string)$values[$key];
        };
        $networkId = (int)($values['network_id'] ?? 0);
        if ($networkId <= 0 && $networks) {
            $networkId = (int)($networks[0]['id'] ?? 0);
        }
        $scanType = $val('scan_type', 'both');
        $scanMode = $val('scan_mode', 'standard');
        $scheduleType = $val('schedule_type', 'interval');
        $nextRunAt = trim($val('next_run_at', ''));
        $nextRunDisplay = $nextRunAt !== ''
            ? str_replace('T', ' ', substr($nextRunAt, 0, 19))
            : '';
        ?>
        <div class="grid-2">
          <label><?= $esc($t('Rete Target')) ?>
            <select name="network_id" required data-schedule-field="network_id">
              <?php foreach ($networks as $n): ?>
                <?php $netId = (int)($n['id'] ?? 0); ?>
                <option value="<?= $netId ?>" <?= $networkId === $netId ? 'selected' : '' ?>>
                  <?= $esc((string)($n['name'] ?? '') . ' (' . (string)($n['cidr'] ?? '') . ')') ?>
                </option>
              <?php endforeach; ?>
            </select>
          </label>
          <label><?= $esc($t('Nome Profilo')) ?>
            <input type="text" name="name" value="<?= $esc($val('name')) ?>"
                   placeholder="<?= $esc($t('Audit Standard Orario')) ?>" required
                   data-schedule-field="name">
          </label>
        </div>
        <div class="schedule-network-context muted" data-network-context aria-live="polite"></div>

        <div class="grid-2">
          <label><?= $esc($t('Protocolli')) ?>
            <select name="scan_type" data-schedule-field="scan_type">
              <?php foreach (['both' => 'TCP + UDP', 'tcp' => $t('Solo TCP'), 'udp' => $t('Solo UDP')] as $typeValue => $typeLabel): ?>
                <option value="<?= $esc($typeValue) ?>" <?= $scanType === $typeValue ? 'selected' : '' ?>>
                  <?= $esc($typeLabel) ?>
                </option>
              <?php endforeach; ?>
            </select>
          </label>
          <label><?= $esc($t('Modalità')) ?>
            <select name="scan_mode" data-schedule-field="scan_mode">
              <?php foreach (['quick' => 'Quick', 'standard' => 'Standard', 'deep' => 'Deep', 'banner_only' => 'Banner Only'] as $modeValue => $modeLabel): ?>
                <option value="<?= $esc($modeValue) ?>" <?= $scanMode === $modeValue ? 'selected' : '' ?>>
                  <?= $esc($modeLabel) ?>
                </option>
              <?php endforeach; ?>
            </select>
          </label>
        </div>

        <fieldset class="form-fieldset schedule-section">
          <legend><?= $esc($t('Porte e prestazioni')) ?></legend>
          <div class="grid-2">
            <label><?= $esc($t('Porte TCP')) ?>
              <input type="text" name="tcp_ports_spec" value="<?= $esc($val('tcp_ports_spec', '22,80,443,3306,5432,8080')) ?>"
                     data-port-spec="tcp"
                     data-schedule-field="tcp_ports_spec"
                     aria-describedby="<?= $esc($prefix) ?>-tcp-ports-error"
                     placeholder="22,80,443,8000-8080">
            </label>
            <label><?= $esc($t('Porte UDP')) ?>
              <input type="text" name="udp_ports_spec" value="<?= $esc($val('udp_ports_spec', '53,123,161')) ?>"
                     data-port-spec="udp"
                     data-schedule-field="udp_ports_spec"
                     aria-describedby="<?= $esc($prefix) ?>-udp-ports-error"
                     placeholder="53,123,161">
            </label>
          </div>
          <div class="schedule-presets" role="group" aria-label="<?= $esc($t('Preset porte')) ?>">
            <span class="muted"><?= $esc($t('Preset porte')) ?>:</span>
            <button type="button" class="btn btn-sm" data-port-preset="minimal"
                    data-tcp-ports="22,80,443" data-udp-ports="53">
              <?= $esc($t('Minimal')) ?>
            </button>
            <button type="button" class="btn btn-sm" data-port-preset="web-db"
                    data-tcp-ports="80,443,3306,5432,6379,8080,8443" data-udp-ports="53,123">
              <?= $esc($t('Web/DB')) ?>
            </button>
            <button type="button" class="btn btn-sm" data-port-preset="infra-snmp"
                    data-tcp-ports="22,80,443,830,3389" data-udp-ports="53,123,161,162">
              <?= $esc($t('Infra/SNMP')) ?>
            </button>
          </div>
          <p class="muted form-hint"><?= $esc($t('Usa porte 1-65535 o intervalli a-b separati da virgola. Duplicati e sovrapposizioni vengono normalizzati.')) ?></p>

          <div class="alert alert-err schedule-field-error" id="<?= $esc($prefix) ?>-tcp-ports-error"
               data-field-error="tcp_ports_spec" role="alert" hidden></div>
          <div class="alert alert-err schedule-field-error" id="<?= $esc($prefix) ?>-udp-ports-error"
               data-field-error="udp_ports_spec" role="alert" hidden></div>

          <div class="grid-2">
            <label><?= $esc($t('Timeout (sec)')) ?>
              <input type="number" step="0.1" min="0.1" max="30" name="timeout_seconds"
                     value="<?= $esc($val('timeout_seconds', '1.0')) ?>"
                     data-schedule-field="timeout_seconds"
                     aria-describedby="<?= $esc($prefix) ?>-timeout-error">
            </label>
            <label><?= $esc($t('Concorrenza')) ?>
              <input type="number" min="1" max="500" name="concurrency"
                     value="<?= $esc($val('concurrency', '50')) ?>"
                     data-schedule-field="concurrency"
                     aria-describedby="<?= $esc($prefix) ?>-concurrency-error">
            </label>
          </div>
          <div class="alert alert-err schedule-field-error" id="<?= $esc($prefix) ?>-timeout-error"
               data-field-error="timeout_seconds" role="alert" hidden></div>
          <div class="alert alert-err schedule-field-error" id="<?= $esc($prefix) ?>-concurrency-error"
               data-field-error="concurrency" role="alert" hidden></div>

          <div class="alert alert-warn schedule-hint" data-snmp-hint role="status" hidden></div>
          <div class="alert alert-warn schedule-hint" data-schedule-guardrails role="status" hidden></div>
        </fieldset>

        <fieldset class="form-fieldset schedule-section">
          <legend><?= $esc($t('Tipo Tempistica')) ?></legend>
          <div class="grid-2">
            <label><?= $esc($t('Tipo Tempistica')) ?>
              <select name="schedule_type" data-schedule-field="schedule_type">
                <?php foreach (['interval' => $t('Intervallo (minuti)'), 'cron' => $t('Espressione Cron'), 'manual' => $t('Manuale')] as $schedTypeValue => $schedTypeLabel): ?>
                  <option value="<?= $esc($schedTypeValue) ?>" <?= $scheduleType === $schedTypeValue ? 'selected' : '' ?>>
                    <?= $esc($schedTypeLabel) ?>
                  </option>
                <?php endforeach; ?>
              </select>
            </label>
            <label data-schedule-field-wrap="interval">
              <?= $esc($t('Intervallo (minuti)')) ?>
              <input type="number" min="1" max="10080" name="interval_minutes"
                     value="<?= $esc($val('interval_minutes', '60')) ?>"
                     data-schedule-field="interval_minutes"
                     aria-describedby="<?= $esc($prefix) ?>-interval-error">
            </label>
            <label data-schedule-field-wrap="cron">
              <?= $esc($t('Espressione Cron (opzionale)')) ?>
              <input type="text" name="cron_expr" value="<?= $esc($val('cron_expr')) ?>"
                     placeholder="0 2 * * *"
                     data-schedule-field="cron_expr"
                     aria-describedby="<?= $esc($prefix) ?>-cron-error <?= $esc($prefix) ?>-cron-warning">
            </label>
          </div>
          <div class="alert alert-err schedule-field-error" id="<?= $esc($prefix) ?>-interval-error"
               data-field-error="interval_minutes" role="alert" hidden></div>
          <div class="alert alert-err schedule-field-error" id="<?= $esc($prefix) ?>-cron-error"
               data-field-error="cron_expr" role="alert" hidden></div>
          <div class="alert alert-warn schedule-hint" id="<?= $esc($prefix) ?>-cron-warning"
               data-cron-warning role="status" hidden></div>
          <div class="schedule-next-run muted" data-schedule-next-run aria-live="polite">
            <?= $esc($t('Prossima esecuzione:')) ?>
            <strong><?= $esc($nextRunDisplay !== '' ? $nextRunDisplay : $t('Calcolata al salvataggio')) ?></strong>
          </div>
        </fieldset>
        <?php
    }
}
