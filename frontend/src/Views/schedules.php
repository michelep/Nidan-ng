<?php
// src/Views/schedules.php
declare(strict_types=1);

require_once __DIR__ . '/partials/schedule_fields.php';

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteSchedules = !empty($perms['schedules']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;
$editSchedule = null;
$newSchedule = null;
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

$normalizePortSpec = static function (string $raw) use ($t): array {
    $clean = trim($raw);
    if ($clean === '') {
        return ['value' => '', 'invalid' => []];
    }
    $intervals = [];
    $invalid = [];
    foreach (preg_split('/[\s,]+/', $clean) ?: [] as $token) {
        if ($token === '') {
            continue;
        }
        if (!preg_match('/^(\d{1,5})(?:-(\d{1,5}))?$/', $token, $matches)) {
            $invalid[] = $token;
            continue;
        }
        $start = (int)$matches[1];
        $end = array_key_exists(2, $matches) && $matches[2] !== '' ? (int)$matches[2] : $start;
        if ($start < 1 || $end < 1 || $start > 65535 || $end > 65535 || $start > $end) {
            $invalid[] = $token;
            continue;
        }
        $intervals[] = [$start, $end];
    }
    if ($invalid) {
        return ['value' => '', 'invalid' => $invalid];
    }
    if (!$intervals) {
        return ['value' => '', 'invalid' => []];
    }
    usort($intervals, static fn(array $a, array $b): int => [$a[0], $a[1]] <=> [$b[0], $b[1]]);
    $merged = [$intervals[0]];
    foreach (array_slice($intervals, 1) as [$start, $end]) {
        $lastIndex = count($merged) - 1;
        [$lastStart, $lastEnd] = $merged[$lastIndex];
        if ($start <= $lastEnd + 1) {
            $merged[$lastIndex] = [$lastStart, max($lastEnd, $end)];
        } else {
            $merged[] = [$start, $end];
        }
    }
    $parts = array_map(
        static fn(array $interval): string => $interval[0] === $interval[1]
            ? (string)$interval[0]
            : $interval[0] . '-' . $interval[1],
        $merged
    );
    return ['value' => implode(',', $parts), 'invalid' => []];
};

$parseTiming = static function (
    string $scheduleType,
    string $intervalRaw,
    string $cronRaw
) use ($t): array {
    if (!in_array($scheduleType, ['manual', 'interval', 'cron'], true)) {
        return ['valid' => false, 'error' => $t('Tipo tempistica non valido')];
    }
    if ($scheduleType === 'interval') {
        $raw = trim($intervalRaw);
        if ($raw === '' || !ctype_digit($raw) || (int)$raw < 1 || (int)$raw > 10080) {
            return ['valid' => false, 'error' => $t('Intervallo non valido (1-10080 minuti).')];
        }
        return ['valid' => true, 'interval_minutes' => (int)$raw, 'cron_expr' => null];
    }
    if ($scheduleType === 'cron') {
        $expr = trim($cronRaw);
        if ($expr === '') {
            return ['valid' => false, 'error' => $t('Espressione cron obbligatoria per pianificazioni cron.')];
        }
        return ['valid' => true, 'interval_minutes' => null, 'cron_expr' => $expr];
    }
    return ['valid' => true, 'interval_minutes' => null, 'cron_expr' => null];
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');

    if (!$canWriteSchedules) {
        $flashError = $t('Non hai i permessi di scrittura sulle Pianificazioni.');
    } elseif ($action === 'create_schedule') {
        $networkId = (int)($_POST['network_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $scanType = (string)($_POST['scan_type'] ?? 'both');
        $scanMode = (string)($_POST['scan_mode'] ?? 'standard');
        $tcpRaw = trim((string)($_POST['tcp_ports_spec'] ?? ''));
        $udpRaw = trim((string)($_POST['udp_ports_spec'] ?? ''));
        $timeoutRaw = trim((string)($_POST['timeout_seconds'] ?? '1.0'));
        $concurrencyRaw = trim((string)($_POST['concurrency'] ?? '50'));
        $scheduleType = (string)($_POST['schedule_type'] ?? 'interval');
        $intervalRaw = trim((string)($_POST['interval_minutes'] ?? ''));
        $cronExpr = trim((string)($_POST['cron_expr'] ?? ''));
        $newSchedule = [
            'network_id' => $networkId,
            'name' => $name,
            'scan_type' => $scanType,
            'scan_mode' => $scanMode,
            'tcp_ports_spec' => $tcpRaw,
            'udp_ports_spec' => $udpRaw,
            'timeout_seconds' => $timeoutRaw,
            'concurrency' => $concurrencyRaw,
            'schedule_type' => $scheduleType,
            'interval_minutes' => $intervalRaw,
            'cron_expr' => $cronExpr,
        ];
        $validationError = null;
        if ($networkId <= 0 || $name === '') {
            $validationError = $t('Seleziona una rete e specifica un nome per la pianificazione.');
        }
        $tcpNorm = $normalizePortSpec($tcpRaw);
        $udpNorm = $normalizePortSpec($udpRaw);
        $timing = $parseTiming($scheduleType, $intervalRaw, $cronExpr);
        $timeout = is_numeric($timeoutRaw) ? (float)$timeoutRaw : -1.0;
        $concurrency = ctype_digit($concurrencyRaw) ? (int)$concurrencyRaw : 0;
        if ($validationError === null && $tcpNorm['invalid']) {
            $validationError = $t('Porte {label} non valide: {values}', [
                'label' => 'TCP',
                'values' => implode(', ', $tcpNorm['invalid']),
            ]);
        }
        if ($validationError === null && $udpNorm['invalid']) {
            $validationError = $t('Porte {label} non valide: {values}', [
                'label' => 'UDP',
                'values' => implode(', ', $udpNorm['invalid']),
            ]);
        }
        if ($validationError === null && $timeoutRaw !== '' && ($timeout < 0.1 || $timeout > 30.0)) {
            $validationError = $t('Timeout non valido (0.1-30 secondi).');
        }
        if ($validationError === null && ($concurrencyRaw === '' || $concurrency < 1 || $concurrency > 500)) {
            $validationError = $t('Concorrenza non valida (1-500).');
        }
        if ($validationError === null && !$timing['valid']) {
            $validationError = (string)$timing['error'];
        }

        if ($validationError !== null) {
            $flashError = $validationError;
            $activeModal = 'modal-new-schedule';
        } else {
            $body = [
                'network_id' => $networkId,
                'name' => $name,
                'scan_type' => $scanType,
                'scan_mode' => $scanMode,
                'tcp_ports_spec' => $tcpNorm['value'],
                'udp_ports_spec' => $udpNorm['value'],
                'timeout_seconds' => $timeoutRaw !== '' ? $timeout : 1.0,
                'concurrency' => $concurrency,
                'schedule_type' => $scheduleType,
                'interval_minutes' => $timing['interval_minutes'],
                'cron_expr' => $timing['cron_expr'],
                'is_enabled' => true,
            ];
            $res = $api->request('POST', 'schedules', $body);
            if (!empty($res['ok'])) {
                $flashSuccess = $t("Pianificazione '{name}' creata.", ['name' => $name]);
                $newSchedule = null;
            } else {
                $flashError = $t('Errore creazione pianificazione: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
                $activeModal = 'modal-new-schedule';
            }
        }
    } elseif ($action === 'update_schedule') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        $networkId = (int)($_POST['network_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $scanType = (string)($_POST['scan_type'] ?? 'both');
        $scanMode = (string)($_POST['scan_mode'] ?? 'standard');
        $tcpRaw = trim((string)($_POST['tcp_ports_spec'] ?? ''));
        $udpRaw = trim((string)($_POST['udp_ports_spec'] ?? ''));
        $timeoutRaw = trim((string)($_POST['timeout_seconds'] ?? '1.0'));
        $concurrencyRaw = trim((string)($_POST['concurrency'] ?? '50'));
        $scheduleType = (string)($_POST['schedule_type'] ?? 'interval');
        $intervalRaw = trim((string)($_POST['interval_minutes'] ?? ''));
        $cronExpr = trim((string)($_POST['cron_expr'] ?? ''));
        $editSchedule = [
            'id' => $scheduleId,
            'network_id' => $networkId,
            'name' => $name,
            'scan_type' => $scanType,
            'scan_mode' => $scanMode,
            'tcp_ports_spec' => $tcpRaw,
            'udp_ports_spec' => $udpRaw,
            'timeout_seconds' => $timeoutRaw,
            'concurrency' => $concurrencyRaw,
            'schedule_type' => $scheduleType,
            'interval_minutes' => $intervalRaw,
            'cron_expr' => $cronExpr,
        ];
        $validationError = null;
        if ($scheduleId <= 0 || $networkId <= 0 || $name === '') {
            $validationError = $t('Seleziona una rete e specifica un nome per la pianificazione.');
        }
        $tcpNorm = $normalizePortSpec($tcpRaw);
        $udpNorm = $normalizePortSpec($udpRaw);
        $timing = $parseTiming($scheduleType, $intervalRaw, $cronExpr);
        $timeout = is_numeric($timeoutRaw) ? (float)$timeoutRaw : -1.0;
        $concurrency = ctype_digit($concurrencyRaw) ? (int)$concurrencyRaw : 0;
        if ($validationError === null && $tcpNorm['invalid']) {
            $validationError = $t('Porte {label} non valide: {values}', [
                'label' => 'TCP',
                'values' => implode(', ', $tcpNorm['invalid']),
            ]);
        }
        if ($validationError === null && $udpNorm['invalid']) {
            $validationError = $t('Porte {label} non valide: {values}', [
                'label' => 'UDP',
                'values' => implode(', ', $udpNorm['invalid']),
            ]);
        }
        if ($validationError === null && $timeoutRaw !== '' && ($timeout < 0.1 || $timeout > 30.0)) {
            $validationError = $t('Timeout non valido (0.1-30 secondi).');
        }
        if ($validationError === null && ($concurrencyRaw === '' || $concurrency < 1 || $concurrency > 500)) {
            $validationError = $t('Concorrenza non valida (1-500).');
        }
        if ($validationError === null && !$timing['valid']) {
            $validationError = (string)$timing['error'];
        }

        if ($validationError !== null) {
            $flashError = $validationError;
            $activeModal = 'modal-edit-schedule';
        } else {
            $res = $api->request('PATCH', "schedules/{$scheduleId}", [
                'network_id' => $networkId,
                'name' => $name,
                'scan_type' => $scanType,
                'scan_mode' => $scanMode,
                'tcp_ports_spec' => $tcpNorm['value'],
                'udp_ports_spec' => $udpNorm['value'],
                'timeout_seconds' => $timeoutRaw !== '' ? $timeout : 1.0,
                'concurrency' => $concurrency,
                'schedule_type' => $scheduleType,
                'interval_minutes' => $timing['interval_minutes'],
                'cron_expr' => $timing['cron_expr'],
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = $t("Pianificazione '{name}' aggiornata.", ['name' => $name]);
                $editSchedule = null;
            } else {
                $flashError = $t('Errore aggiornamento pianificazione: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
                $activeModal = 'modal-edit-schedule';
            }
        }
    } elseif ($action === 'delete_schedule') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        if ($scheduleId <= 0) {
            $flashError = $t('ID pianificazione non valido.');
        } else {
            $res = $api->request('DELETE', "schedules/{$scheduleId}");
            if (!empty($res['ok'])) {
                $deletedName = (string)($res['data']['name'] ?? ($_POST['schedule_name'] ?? ''));
                $flashSuccess = $t("Pianificazione '{name}' eliminata.", ['name' => $deletedName]);
            } else {
                $flashError = $t('Errore eliminazione pianificazione: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($action === 'run_schedule_now') {
        $scheduleId = (int)($_POST['schedule_id'] ?? 0);
        if ($scheduleId <= 0) {
            $flashError = $t('ID pianificazione non valido.');
        } else {
            $res = $api->request('POST', "schedules/{$scheduleId}/run-now");
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Pianificazione #{id} avviata.', ['id' => $scheduleId]);
            } else {
                $flashError = $t('Errore avvio pianificazione: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    }
}

$netsRes = $api->request('GET', 'networks');
$networks = ($netsRes['ok'] && is_array($netsRes['data'])) ? $netsRes['data'] : [];

$sitesRes = $api->request('GET', 'sites');
$sites = (!empty($sitesRes['ok']) && is_array($sitesRes['data'])) ? $sitesRes['data'] : [];

$agentsRes = $api->request('GET', 'agents');
$agentsAvailable = !empty($agentsRes['ok']) && is_array($agentsRes['data']);
$agents = $agentsAvailable ? $agentsRes['data'] : [];

$schedRes = $api->request('GET', 'schedules');
$schedules = ($schedRes['ok'] && is_array($schedRes['data'])) ? $schedRes['data'] : [];

$sitesById = [];
foreach ($sites as $site) {
    $siteId = (int)($site['id'] ?? 0);
    if ($siteId > 0) {
        $sitesById[$siteId] = (string)($site['name'] ?? ('#' . $siteId));
    }
}
$networkMeta = [];
foreach ($networks as $net) {
    $netId = (int)($net['id'] ?? 0);
    if ($netId <= 0) {
        continue;
    }
    $siteId = isset($net['site_id']) && $net['site_id'] !== null ? (int)$net['site_id'] : null;
    $networkMeta[$netId] = [
        'id' => $netId,
        'name' => (string)($net['name'] ?? ('#' . $netId)),
        'cidr' => (string)($net['cidr'] ?? ''),
        'site_id' => $siteId,
        'site_name' => $siteId !== null ? ($sitesById[$siteId] ?? ('#' . $siteId)) : '',
        'vlan_id' => isset($net['vlan_id']) && $net['vlan_id'] !== null ? (int)$net['vlan_id'] : null,
        'agents' => [],
        'has_active_agent' => false,
        'has_snmp_agent' => false,
    ];
}
if ($agentsAvailable) {
    foreach ($agents as $agent) {
        if (empty($agent['is_active'])) {
            continue;
        }
        $agentName = trim((string)($agent['name'] ?? ''));
        if ($agentName === '') {
            continue;
        }
        $agentZone = trim((string)($agent['zone_label'] ?? ''));
        $agentSnmpProfileId = isset($agent['snmp_profile_id']) && $agent['snmp_profile_id'] !== null
            ? (int)$agent['snmp_profile_id']
            : null;
        $agentNetworks = is_array($agent['networks'] ?? null) ? $agent['networks'] : [];
        if (!$agentNetworks && !empty($agent['network_id'])) {
            $agentNetworks = [['id' => (int)$agent['network_id']]];
        }
        foreach ($agentNetworks as $agentNet) {
            $netId = (int)($agentNet['id'] ?? 0);
            if ($netId <= 0 || !isset($networkMeta[$netId])) {
                continue;
            }
            $networkMeta[$netId]['agents'][] = [
                'name' => $agentName,
                'zone' => $agentZone,
                'snmp_profile_id' => $agentSnmpProfileId,
            ];
            $networkMeta[$netId]['has_active_agent'] = true;
            if ($agentSnmpProfileId !== null) {
                $networkMeta[$netId]['has_snmp_agent'] = true;
            }
        }
    }
}
$networkMetaJson = json_encode(
    (object)$networkMeta,
    JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
) ?: '{}';

$defaultNetworkId = (int)($networks[0]['id'] ?? 0);
$createValues = $newSchedule ?? [
    'network_id' => $defaultNetworkId,
    'name' => '',
    'scan_type' => 'both',
    'scan_mode' => 'standard',
    'tcp_ports_spec' => '22,80,443,3306,5432,8080',
    'udp_ports_spec' => '53,123,161',
    'timeout_seconds' => '1.0',
    'concurrency' => '50',
    'schedule_type' => 'interval',
    'interval_minutes' => '60',
    'cron_expr' => '',
    'next_run_at' => '',
];
$editValues = $editSchedule ?? [
    'network_id' => $defaultNetworkId,
    'name' => '',
    'scan_type' => 'both',
    'scan_mode' => 'standard',
    'tcp_ports_spec' => '22,80,443,3306,5432,8080',
    'udp_ports_spec' => '53,123,161',
    'timeout_seconds' => '1.0',
    'concurrency' => '50',
    'schedule_type' => 'interval',
    'interval_minutes' => '60',
    'cron_expr' => '',
    'next_run_at' => '',
];

$formatScheduleTs = static function ($raw): string {
    $value = trim((string)($raw ?? ''));
    if ($value === '') {
        return '-';
    }
    $value = str_replace('T', ' ', $value);
    return substr($value, 0, 19);
};
$formatAgentSummary = static function (array $agentsList): string {
    $parts = [];
    foreach ($agentsList as $agent) {
        $name = trim((string)($agent['name'] ?? ''));
        if ($name === '') {
            continue;
        }
        $zone = trim((string)($agent['zone'] ?? ''));
        $parts[] = $zone !== '' ? $name . ' [' . $zone . ']' : $name;
    }
    return implode(', ', $parts);
};
?>
<div id="schedulesPage" data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>"
     data-label-active="<?= $esc($t('Attivo')) ?>"
     data-label-paused="<?= $esc($t('In pausa')) ?>"
     data-label-pause="<?= $esc($t('Metti in pausa')) ?>"
     data-label-enable="<?= $esc($t('Attiva')) ?>"
     data-label-network-error="<?= $esc($t('Errore di comunicazione con il server.')) ?>"
     data-network-meta="<?= $esc($networkMetaJson) ?>"
     data-network-meta-agents-known="<?= $agentsAvailable ? '1' : '0' ?>"
     data-label-tcp-invalid="<?= $esc($t('Porte {label} non valide: {values}', ['label' => 'TCP', 'values' => '{values}'])) ?>"
     data-label-udp-invalid="<?= $esc($t('Porte {label} non valide: {values}', ['label' => 'UDP', 'values' => '{values}'])) ?>"
     data-label-cron-required="<?= $esc($t('Espressione cron obbligatoria per pianificazioni cron.')) ?>"
     data-label-cron-invalid="<?= $esc($t('Espressione cron non valida.')) ?>"
     data-label-cron-warning="<?= $esc($t('Cron non verificabile completamente lato client: verrà validato dal server.')) ?>"
     data-label-interval-invalid="<?= $esc($t('Intervallo non valido (1-10080 minuti).')) ?>"
     data-label-timeout-invalid="<?= $esc($t('Timeout non valido (0.1-30 secondi).')) ?>"
     data-label-concurrency-invalid="<?= $esc($t('Concorrenza non valida (1-500).')) ?>"
     data-label-next-run="<?= $esc($t('Prossima esecuzione:')) ?>"
     data-label-next-manual="<?= $esc($t('Nessuna (manuale)')) ?>"
     data-label-next-paused="<?= $esc($t('Pianificazione in pausa')) ?>"
     data-label-next-save="<?= $esc($t('Calcolata al salvataggio')) ?>"
     data-label-next-unavailable="<?= $esc($t('Anteprima non disponibile')) ?>"
     data-label-context-scope="<?= $esc($t('Perimetro: singola rete (network_id)')) ?>"
     data-label-context-site="<?= $esc($t('Sito:')) ?>"
     data-label-context-agents="<?= $esc($t('Agenti assegnati:')) ?>"
     data-label-context-no-agents="<?= $esc($t('Nessun agente attivo assegnato')) ?>"
     data-label-context-agents-unknown="<?= $esc($t('Informazioni agente non disponibili')) ?>"
     data-label-snmp-hint="<?= $esc($t('Porta 161/UDP inclusa ma nessun agente attivo con profilo SNMP è assegnato a questa rete.')) ?>"
     data-label-snmp-hint-unknown="<?= $esc($t('Porta 161/UDP inclusa: verifica che un agente con profilo SNMP sia assegnato alla rete.')) ?>"
     data-label-warn-concurrency="<?= $esc($t('Concorrenza elevata ({n}): possibile throttling o packet loss.')) ?>"
     data-label-warn-timeout-low="<?= $esc($t('Timeout molto basso ({t}s): possibili falsi negativi.')) ?>"
     data-label-warn-timeout-high="<?= $esc($t('Timeout elevato ({t}s): scansioni più lente.')) ?>"
     data-label-warn-wide="<?= $esc($t('Subnet ampia ({cidr}): considera timeout/concorrenza più conservativi.')) ?>"
     data-label-warn-interval="<?= $esc($t('Intervallo molto breve ({n} minuti): rischio sovrapposizione job e carico elevato.')) ?>"
     data-label-warn-cron="<?= $esc($t('Espressione cron molto frequente: rischio sovrapposizione job e carico elevato.')) ?>">

<?php if ($canWriteSchedules): ?>
<div class="toolbar-row">
  <button type="button" class="btn btn-primary" data-open-modal="modal-new-schedule"><?= $esc($t('Nuova Pianificazione & Modalità')) ?></button>
</div>

<dialog id="modal-new-schedule" class="modal" aria-labelledby="modal-new-schedule-title">
  <div class="modal-header">
    <h3 id="modal-new-schedule-title"><?= $esc($t('Nuova Pianificazione & Modalità')) ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
  </div>
  <form method="post" class="modal-body" data-schedule-form data-schedule-mode="create">
    <input type="hidden" name="action" value="create_schedule">
    <?php nidan_render_schedule_fields([
        'prefix' => 'create',
        'networks' => $networks,
        'values' => $createValues,
    ]); ?>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
      <button type="submit" class="btn btn-primary"><?= $esc($t('Crea Pianificazione')) ?></button>
    </div>
  </form>
</dialog>

<dialog id="modal-edit-schedule" class="modal" aria-labelledby="modal-edit-schedule-title">
  <div class="modal-header">
    <h3 id="modal-edit-schedule-title"><?= $esc($t('Modifica Pianificazione')) ?></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
  </div>
  <form method="post" class="modal-body" id="editScheduleForm" data-schedule-form data-schedule-mode="edit">
    <input type="hidden" name="action" value="update_schedule">
    <input type="hidden" name="schedule_id" value="<?= (int)($editValues['id'] ?? 0) ?>">
    <?php nidan_render_schedule_fields([
        'prefix' => 'edit',
        'networks' => $networks,
        'values' => $editValues,
    ]); ?>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
      <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Modifiche')) ?></button>
    </div>
  </form>
</dialog>
<?php endif; ?>

<div class="card">
  <h2><?= $esc($t('Pianificazioni')) ?></h2>
  <div id="scheduleAjaxFeedback" class="alert" role="status" hidden></div>
  <table>
    <thead>
      <tr>
        <th><?= $esc($t('Profilo')) ?></th>
        <th><?= $esc($t('Rete')) ?></th>
        <th><?= $esc($t('Modalità / Tipo')) ?></th>
        <th><?= $esc($t('Tempistica')) ?></th>
        <th><?= $esc($t('Stato')) ?></th>
        <th><?= $esc($t('Ultima / Prossima')) ?></th>
        <th><?= $esc($t('Azioni')) ?></th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($schedules as $s): ?>
        <?php
          $sid = (int)($s['id'] ?? 0);
          $sEnabled = !empty($s['is_enabled']);
          $sTimeout = (string)($s['timeout_seconds'] ?? '1.0');
          $sNetworkId = (int)($s['network_id'] ?? 0);
          $sMeta = $networkMeta[$sNetworkId] ?? null;
          $sNetworkName = (string)($s['network_name'] ?? ($sMeta['name'] ?? ''));
          $sNetworkCidr = (string)($s['network_cidr'] ?? ($sMeta['cidr'] ?? ''));
          $sSiteName = (string)($s['network_site_name'] ?? ($sMeta['site_name'] ?? ''));
          $sAgents = trim((string)($s['network_agents'] ?? ''));
          if ($sAgents === '' && is_array($sMeta['agents'] ?? null)) {
              $sAgents = $formatAgentSummary($sMeta['agents']);
          }
        ?>
        <tr data-schedule-row="<?= $sid ?>">
          <td><strong><?= $esc((string)($s['name'] ?? '')) ?></strong></td>
          <td>
            <strong><?= $esc($sNetworkName) ?></strong>
            <?php if ($sNetworkCidr !== ''): ?><br><code><?= $esc($sNetworkCidr) ?></code><?php endif; ?>
            <?php if ($sSiteName !== '' || $sAgents !== ''): ?>
              <div class="muted schedule-row-meta">
                <?php if ($sSiteName !== ''): ?><?= $esc($t('Sito:')) ?> <?= $esc($sSiteName) ?><?php endif; ?>
                <?php if ($sSiteName !== '' && $sAgents !== ''): ?> · <?php endif; ?>
                <?php if ($sAgents !== ''): ?><?= $esc($t('Agenti assegnati:')) ?> <?= $esc($sAgents) ?><?php endif; ?>
              </div>
            <?php endif; ?>
          </td>
          <td><?= $esc((string)($s['scan_mode'] ?? '') . ' · ' . strtoupper((string)($s['scan_type'] ?? ''))) ?></td>
          <td>
            <?= $esc((string)($s['schedule_type'] ?? '')) ?>
            <?php if (!empty($s['interval_minutes'])): ?>(<?= (int)$s['interval_minutes'] ?>m)<?php endif; ?>
            <?php if (!empty($s['cron_expr'])): ?><code><?= $esc((string)$s['cron_expr']) ?></code><?php endif; ?>
          </td>
          <td>
            <span class="badge <?= $sEnabled ? 'badge-up' : 'badge-down' ?>" data-schedule-status>
              <?= $esc($sEnabled ? $t('Attivo') : $t('In pausa')) ?>
            </span>
          </td>
          <td class="muted">
            <?= $esc($t('Ultima esecuzione:')) ?> <span data-schedule-last><?= $esc($formatScheduleTs($s['last_run_at'] ?? null)) ?></span><br>
            <?= $esc($t('Prossima esecuzione:')) ?> <span data-schedule-next><?= $esc($formatScheduleTs($s['next_run_at'] ?? null)) ?></span>
          </td>
          <td>
            <?php if ($canWriteSchedules): ?>
              <div class="action-group">
                <button type="button" class="btn btn-sm"
                        data-open-modal="modal-edit-schedule"
                        data-edit-schedule
                        data-schedule-id="<?= $sid ?>"
                        data-schedule-network-id="<?= $sNetworkId ?>"
                        data-schedule-name="<?= $esc((string)($s['name'] ?? '')) ?>"
                        data-schedule-scan-type="<?= $esc((string)($s['scan_type'] ?? 'both')) ?>"
                        data-schedule-scan-mode="<?= $esc((string)($s['scan_mode'] ?? 'standard')) ?>"
                        data-schedule-tcp-ports="<?= $esc((string)($s['tcp_ports_spec'] ?? '')) ?>"
                        data-schedule-udp-ports="<?= $esc((string)($s['udp_ports_spec'] ?? '')) ?>"
                        data-schedule-timeout="<?= $esc($sTimeout) ?>"
                        data-schedule-concurrency="<?= (int)($s['concurrency'] ?? 50) ?>"
                        data-schedule-type="<?= $esc((string)($s['schedule_type'] ?? 'interval')) ?>"
                        data-schedule-interval="<?= isset($s['interval_minutes']) && $s['interval_minutes'] !== null ? (int)$s['interval_minutes'] : '' ?>"
                        data-schedule-cron="<?= $esc((string)($s['cron_expr'] ?? '')) ?>"
                        data-schedule-next-run="<?= $esc((string)($s['next_run_at'] ?? '')) ?>"
                        data-schedule-current-enabled="<?= $sEnabled ? '1' : '0' ?>"
                        title="<?= $esc($t('Modifica')) ?>" aria-label="<?= $esc($t('Modifica')) ?>">
                  <i class="fa-solid fa-pen" aria-hidden="true"></i>
                </button>
                <button type="button" class="btn btn-sm"
                        data-schedule-toggle
                        data-schedule-id="<?= $sid ?>"
                        data-schedule-enabled="<?= $sEnabled ? '1' : '0' ?>"
                        title="<?= $esc($sEnabled ? $t('Metti in pausa') : $t('Attiva')) ?>"
                        aria-label="<?= $esc($sEnabled ? $t('Metti in pausa') : $t('Attiva')) ?>">
                  <i class="fa-solid <?= $sEnabled ? 'fa-pause' : 'fa-play' ?>" aria-hidden="true"></i>
                  <span><?= $esc($sEnabled ? $t('Metti in pausa') : $t('Attiva')) ?></span>
                </button>
                <form method="post" class="inline-form">
                  <input type="hidden" name="action" value="run_schedule_now">
                  <input type="hidden" name="schedule_id" value="<?= $sid ?>">
                  <button type="submit" class="btn btn-sm btn-primary"><?= $esc($t('Esegui ora')) ?></button>
                </form>
                <form method="post" class="inline-form"
                      data-confirm="<?= $esc($t('Eliminare la pianificazione "{name}"?', ['name' => (string)($s['name'] ?? '')])) ?>">
                  <input type="hidden" name="action" value="delete_schedule">
                  <input type="hidden" name="schedule_id" value="<?= $sid ?>">
                  <input type="hidden" name="schedule_name" value="<?= $esc((string)($s['name'] ?? '')) ?>">
                  <button type="submit" class="btn btn-sm btn-danger"
                          title="<?= $esc($t('Elimina')) ?>" aria-label="<?= $esc($t('Elimina')) ?>">
                    <i class="fa-solid fa-trash" aria-hidden="true"></i>
                  </button>
                </form>
              </div>
            <?php else: ?>
              <span class="muted">—</span>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$schedules): ?>
        <tr><td colspan="7" class="muted"><?= $esc($t('Nessuna pianificazione presente.')) ?></td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>

</div>
<script src="/js/modals.js" defer></script>
<script src="/js/schedules.js" defer></script>
