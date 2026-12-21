<?php
/**
 * Vista Dashboard di Nidan-ng.
 *
 * Cosa fa questo codice:
 * - Mostra lo stato generale, i KPI operativi e la distribuzione dei nodi.
 * - Visualizza gli IP attivi (tabella filtrabile), i servizi principali e gli elementi che richiedono attenzione.
 * - Supporta il filtro temporale per le metriche operative e il refresh manuale.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */

$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$e = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

$rangeOptions = ['15m', '1h', '24h', '7d'];
$range = strtolower(trim((string)($_GET['range'] ?? '24h')));
if (!in_array($range, $rangeOptions, true)) {
    $range = '24h';
}

$siteId = isset($_GET['site_id']) && ctype_digit((string)$_GET['site_id']) && (int)$_GET['site_id'] > 0
    ? (int)$_GET['site_id']
    : null;
$networkId = isset($_GET['network_id']) && ctype_digit((string)$_GET['network_id']) && (int)$_GET['network_id'] > 0
    ? (int)$_GET['network_id']
    : null;
$scopeParams = ['range' => $range];
if ($siteId !== null) {
    $scopeParams['site_id'] = $siteId;
}
if ($networkId !== null) {
    $scopeParams['network_id'] = $networkId;
}
$dashboardUrl = static function (array $overrides = []) use ($range, $siteId, $networkId): string {
    $params = array_merge(
        ['page' => 'dashboard', 'range' => $range],
        $siteId !== null ? ['site_id' => $siteId] : [],
        $networkId !== null ? ['network_id' => $networkId] : [],
        $overrides
    );
    $params = array_filter($params, static fn($value): bool => $value !== null && $value !== '');
    return '?' . http_build_query($params);
};

$summaryRes = $api->request('GET', 'dashboard/summary?' . http_build_query($scopeParams));
$summary = (!empty($summaryRes['ok']) && is_array($summaryRes['data'])) ? $summaryRes['data'] : [
    'range' => $range,
    'total_hosts' => 0,
    'hosts_up' => 0,
    'hosts_down' => 0,
    'hosts_unknown' => 0,
    'open_ports' => 0,
    'open_vulnerabilities' => 0,
    'vulnerabilities_scanned' => false,
    'last_vulnerability_scan_at' => null,
    'unacknowledged_events' => 0,
    'actionable_unacked_events' => 0,
    'background_unacked_events' => 0,
    'events_in_range' => 0,
    'unacknowledged_events_in_range' => 0,
    'actionable_unacked_events_in_range' => 0,
    'ack_policy' => ['levels' => ['critical', 'important']],
    'online_agents' => 0,
    'last_scan_at' => null,
    'last_agent_heartbeat_at' => null,
    'active_ips' => 0,
    'critical_hosts' => 0,
    'danger_hosts' => 0,
    'warning_hosts' => 0,
    'critical_vulnerabilities' => 0,
    'risk_score' => 0.0,
    'maintenance_active_count' => 0,
    'maintenance_windows' => [],
];

$maintenanceWindows = (isset($summary['maintenance_windows']) && is_array($summary['maintenance_windows']))
    ? $summary['maintenance_windows']
    : [];
$maintenanceActiveCount = (int)($summary['maintenance_active_count'] ?? count($maintenanceWindows));
$firstMaintenanceWindow = $maintenanceWindows[0] ?? null;

$chartsRes = $api->request('GET', 'dashboard/charts?' . http_build_query($scopeParams));
$chartsData = (!empty($chartsRes['ok']) && is_array($chartsRes['data'])) ? $chartsRes['data'] : [
    'range' => $range,
    'host_status' => ['up' => 0, 'down' => 0, 'unknown' => 0],
    'active_ips' => [],
    'active_ips_total' => 0,
    'needs_attention' => [],
    'top_services' => [],
];
$activeIps = (isset($chartsData['active_ips']) && is_array($chartsData['active_ips'])) ? $chartsData['active_ips'] : [];
$needsAttention = (isset($chartsData['needs_attention']) && is_array($chartsData['needs_attention']))
    ? $chartsData['needs_attention']
    : [];
$topServices = (isset($chartsData['top_services']) && is_array($chartsData['top_services']))
    ? $chartsData['top_services']
    : [];
usort($topServices, static function (array $a, array $b): int {
    return ((int)($b['port_count'] ?? 0)) <=> ((int)($a['port_count'] ?? 0));
});
$topServicesTotal = array_sum(array_map(static fn(array $svc): int => (int)($svc['port_count'] ?? 0), $topServices));

$dashboardPerms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canReadReports = !empty($myAcl['is_admin'])
    || !empty($dashboardPerms['reports']['read'])
    || !empty($dashboardPerms['reports']['write']);
$reportScopeValue = $networkId !== null
    ? 'network:' . $networkId
    : ($siteId !== null ? 'site:' . $siteId : '');
$reportExportParams = array_filter([
    'page' => 'reports',
    'new' => '1',
    'scope' => $reportScopeValue,
    'range' => $range,
], static fn($value): bool => $value !== '' && $value !== null);
$reportExportUrl = '?' . http_build_query($reportExportParams);

$criticalParams = [];
if ($siteId !== null) {
    $criticalParams['site_id'] = $siteId;
}
if ($networkId !== null) {
    $criticalParams['network_id'] = $networkId;
}
$criticalRes = $api->request('GET', 'dashboard/critical-hosts' . ($criticalParams ? '?' . http_build_query($criticalParams) : ''));
$criticalHosts = (!empty($criticalRes['ok']) && is_array($criticalRes['data'])) ? $criticalRes['data'] : [];

$sitesRes = $api->request('GET', 'sites');
$sites = (!empty($sitesRes['ok']) && is_array($sitesRes['data'])) ? $sitesRes['data'] : [];
$networksRes = $api->request('GET', 'networks');
$networks = (!empty($networksRes['ok']) && is_array($networksRes['data'])) ? $networksRes['data'] : [];

$formatTimestamp = static function ($raw): string {
    $value = trim((string)($raw ?? ''));
    if ($value === '') {
        return '—';
    }
    $value = str_replace('T', ' ', $value);
    $value = preg_replace('/(\.\d+)?(Z|[+-]\d{2}:?\d{2})$/', '', $value) ?? $value;
    return substr($value, 0, 19);
};

$shortHostname = static function (string $hostname, string $ip): string {
    $hostname = trim($hostname);
    if ($hostname === '' || $hostname === $ip) {
        return '-';
    }
    $short = preg_replace('/\..*$/', '', $hostname);
    return is_string($short) && $short !== '' ? $short : $hostname;
};

$criticalityLabels = [
    'critical' => 'Critico',
    'important' => 'Importante',
    'relevant' => 'Rilevante',
    'normal' => 'Normale',
    'negligible' => 'Trascurabile',
];

$ackPolicy = (isset($summary['ack_policy']) && is_array($summary['ack_policy']))
    ? $summary['ack_policy']
    : ['levels' => ['critical', 'important']];
$ackLevels = array_values(array_filter((array)($ackPolicy['levels'] ?? []), 'is_string'));
if (!$ackLevels) {
    $ackLevels = ['critical', 'important'];
}
$ackLevelsLabel = implode(', ', array_map(
    static fn(string $level): string => $t($criticalityLabels[$level] ?? $level),
    $ackLevels
));
$ackPolicyLabel = $t('Policy ACK: {levels}', ['levels' => $ackLevelsLabel]);
$ackPolicyHint = $t('Gli eventi dei nodi Critico/Importante richiedono ACK; gli altri restano in background salvo override di sicurezza o anomalie di massa.');

$hostsUp = (int)($summary['hosts_up'] ?? 0);
$hostsDown = (int)($summary['hosts_down'] ?? 0);
$hostsUnknown = array_key_exists('hosts_unknown', $summary)
    ? (int)$summary['hosts_unknown']
    : max(0, (int)($summary['total_hosts'] ?? 0) - $hostsUp - $hostsDown);
$statusTotal = $hostsUp + $hostsDown + $hostsUnknown;
$hostsTotal = $statusTotal > 0 ? $statusTotal : (int)($summary['total_hosts'] ?? 0);
$vulnScanned = array_key_exists('vulnerabilities_scanned', $summary)
    ? (bool)$summary['vulnerabilities_scanned']
    : ((int)($summary['open_vulnerabilities'] ?? 0) > 0);
$openVulns = (int)($summary['open_vulnerabilities'] ?? 0);
$criticalVulns = (int)($summary['critical_vulnerabilities'] ?? 0);
$unackEvents = (int)($summary['unacknowledged_events'] ?? 0);
$unackEventsInRange = (int)($summary['unacknowledged_events_in_range'] ?? 0);
$actionableUnacked = array_key_exists('actionable_unacked_events', $summary)
    ? (int)$summary['actionable_unacked_events']
    : $unackEvents;
$backgroundUnacked = array_key_exists('background_unacked_events', $summary)
    ? (int)$summary['background_unacked_events']
    : max(0, $unackEvents - $actionableUnacked);
$actionableUnackedInRange = array_key_exists('actionable_unacked_events_in_range', $summary)
    ? (int)$summary['actionable_unacked_events_in_range']
    : $unackEventsInRange;
$onlineAgents = (int)($summary['online_agents'] ?? 0);
$lastScanDisplay = $formatTimestamp($summary['last_scan_at'] ?? null);
$lastHeartbeatDisplay = $formatTimestamp($summary['last_agent_heartbeat_at'] ?? null);
$activeIpsInitialLimit = 8;

$statusPercent = static function (int $count) use ($statusTotal): float {
    if ($statusTotal <= 0) {
        return 0.0;
    }
    return round(($count / $statusTotal) * 100, 1);
};

$riskScore = (float)($summary['risk_score'] ?? 0);
if ($riskScore >= 7.5) {
    $scoreClass = 'score-critical';
    $scoreLabel = 'Critico';
} elseif ($riskScore >= 5.0) {
    $scoreClass = 'score-danger';
    $scoreLabel = 'Alto';
} elseif ($riskScore >= 2.5) {
    $scoreClass = 'score-warning';
    $scoreLabel = 'Medio';
} else {
    $scoreClass = 'score-normal';
    $scoreLabel = 'Basso';
}
$scorePct = max(0.0, min(100.0, $riskScore * 10.0));
?>

<div class="card overall-status">
  <div class="section-header-between">
    <h2 style="margin:0;">Stato Generale</h2>
    <span class="badge <?= $scoreClass ?>">Rischio <?= htmlspecialchars($scoreLabel, ENT_QUOTES, 'UTF-8') ?></span>
  </div>
  <div class="overall-grid">
    <div class="overall-score <?= $scoreClass ?>">
      <div class="overall-score-value"><?= number_format($riskScore, 1) ?></div>
      <div class="muted">su 10</div>
    </div>
    <div class="overall-metrics">
      <div class="overall-metric">
        <div class="muted">IP attivi</div>
        <div class="overall-value"><?= (int)($summary['active_ips'] ?? 0) ?></div>
      </div>
      <div class="overall-metric">
        <div class="muted">Host critici</div>
        <div class="overall-value crit-text"><?= (int)($summary['critical_hosts'] ?? 0) ?></div>
      </div>
      <div class="overall-metric">
        <div class="muted">Host danger</div>
        <div class="overall-value danger-text"><?= (int)($summary['danger_hosts'] ?? 0) ?></div>
      </div>
      <div class="overall-metric">
        <div class="muted">Host warning</div>
        <div class="overall-value warning-text"><?= (int)($summary['warning_hosts'] ?? 0) ?></div>
      </div>
      <div class="overall-metric">
        <div class="muted">Vulnerabilità critiche</div>
        <div class="overall-value crit-text"><?= $vulnScanned ? (int)($summary['critical_vulnerabilities'] ?? 0) : 'N/A' ?></div>
      </div>
    </div>
  </div>
  <div class="score-bar">
    <div class="score-bar-fill <?= $scoreClass ?>" style="width: <?= number_format($scorePct, 1) ?>%;"></div>
  </div>
  <p class="muted" style="margin:8px 0 0; font-size:0.78rem;">
    Score da 0 (nessun rischio rilevato) a 10 (rischio massimo), calcolato da host critici/danger/warning e vulnerabilità critiche aperte.
  </p>
</div>

<div class="card ops-summary" id="operationalSummary">
  <div class="ops-header">
    <div class="ops-heading">
      <h2>Riepilogo Operativo</h2>
      <div class="ops-meta muted">
        <span>Ultima scansione: <strong><?= $e($lastScanDisplay) ?></strong></span>
        <span aria-hidden="true">·</span>
        <span>Ultimo heartbeat agente: <strong><?= $e($lastHeartbeatDisplay) ?></strong></span>
        <span aria-hidden="true">·</span>
        <a class="ops-meta-link" href="?page=agents">Agenti Online: <strong><?= $onlineAgents ?></strong></a>
      </div>
      <?php if ($maintenanceActiveCount > 0): ?>
        <div class="ops-maintenance">
          <a class="badge badge-maintenance" href="?page=maintenance&amp;window_id=<?= (int)($firstMaintenanceWindow['id'] ?? 0) ?>">
            <i class="fa-solid fa-wrench" aria-hidden="true"></i>
            <?= $e($t('In maintenance')) ?>: <?= $maintenanceActiveCount ?>
          </a>
          <?php if (!empty($firstMaintenanceWindow['name'])): ?>
            <span class="muted"><?= $e((string)$firstMaintenanceWindow['name']) ?></span>
          <?php endif; ?>
        </div>
      <?php endif; ?>
    </div>
    <div class="ops-toolbar">
      <?php if ($sites || $networks): ?>
        <form method="get" class="ops-scope-form">
          <input type="hidden" name="page" value="dashboard">
          <input type="hidden" name="range" value="<?= $e($range) ?>">
          <?php if ($sites): ?>
            <label class="ops-scope-label"><?= $e($t('Sito')) ?>
              <select name="site_id">
                <option value=""><?= $e($t('Tutti i siti')) ?></option>
                <?php foreach ($sites as $site): ?>
                  <option value="<?= (int)($site['id'] ?? 0) ?>" <?= $siteId === (int)($site['id'] ?? 0) ? 'selected' : '' ?>>
                    <?= $e((string)($site['name'] ?? '')) ?>
                  </option>
                <?php endforeach; ?>
              </select>
            </label>
          <?php endif; ?>
          <?php if ($networks): ?>
            <label class="ops-scope-label"><?= $e($t('Rete')) ?>
              <select name="network_id">
                <option value=""><?= $e($t('Tutte le reti')) ?></option>
                <?php foreach ($networks as $network): ?>
                  <option value="<?= (int)($network['id'] ?? 0) ?>" <?= $networkId === (int)($network['id'] ?? 0) ? 'selected' : '' ?>>
                    <?= $e((string)($network['name'] ?? '')) ?>
                  </option>
                <?php endforeach; ?>
              </select>
            </label>
          <?php endif; ?>
          <button type="submit" class="btn btn-sm"><?= $e($t('Applica')) ?></button>
        </form>
      <?php endif; ?>
      <div class="range-switch" role="group" aria-label="Intervallo temporale">
        <?php foreach ($rangeOptions as $rangeOption): ?>
          <a class="range-link <?= $rangeOption === $range ? 'active' : '' ?>"
             href="<?= $e($dashboardUrl(['range' => $rangeOption])) ?>"
             aria-pressed="<?= $rangeOption === $range ? 'true' : 'false' ?>">
            <?= $e($rangeOption) ?>
          </a>
        <?php endforeach; ?>
      </div>
      <?php if ($canReadReports): ?>
        <a class="btn btn-sm" href="<?= $e($reportExportUrl) ?>">
          <i class="fa-solid fa-file-export" aria-hidden="true"></i> Esporta Report Esecutivo
        </a>
      <?php endif; ?>
      <button type="button" class="btn btn-sm ops-refresh" data-dashboard-refresh>
        <i class="fa-solid fa-rotate" aria-hidden="true"></i> Aggiorna dati
      </button>
    </div>
  </div>

  <div class="kpi-grid">
    <article class="kpi-card">
      <div class="kpi-top">
        <span class="kpi-label">Host</span>
        <i class="fa-solid fa-server kpi-icon" aria-hidden="true"></i>
      </div>
      <a class="kpi-main-link" href="?page=hosts&amp;status=all">
        <span class="kpi-value"><?= $hostsTotal ?></span>
        <span class="kpi-caption">Totali</span>
      </a>
      <div class="kpi-breakdown">
        <a class="kpi-chip kpi-chip-up" href="?page=hosts&amp;status=up">UP <strong><?= $hostsUp ?></strong></a>
        <a class="kpi-chip kpi-chip-down" href="?page=hosts&amp;status=down">DOWN <strong><?= $hostsDown ?></strong></a>
        <a class="kpi-chip" href="?page=hosts&amp;status=unknown">Sconosciuti <strong><?= $hostsUnknown ?></strong></a>
      </div>
    </article>

    <article class="kpi-card">
      <div class="kpi-top">
        <span class="kpi-label">Porte Aperte</span>
        <i class="fa-solid fa-plug kpi-icon" aria-hidden="true"></i>
      </div>
      <a class="kpi-main-link" href="?page=services">
        <span class="kpi-value"><?= (int)($summary['open_ports'] ?? 0) ?></span>
        <span class="kpi-caption">Apri servizi</span>
      </a>
      <div class="kpi-caption muted">Service Tag Cloud</div>
    </article>

    <article class="kpi-card">
      <div class="kpi-top">
        <span class="kpi-label">Vulnerabilità Aperte</span>
        <i class="fa-solid fa-shield-halved kpi-icon" aria-hidden="true"></i>
      </div>
      <?php if ($vulnScanned): ?>
        <a class="kpi-main-link" href="?page=vulnerabilities">
          <span class="kpi-value"><?= $openVulns ?></span>
          <span class="kpi-caption"><?= $e($t('Critiche: {n}', ['n' => $criticalVulns])) ?></span>
        </a>
      <?php else: ?>
        <a class="kpi-main-link" href="?page=vulnerabilities">
          <span class="kpi-value kpi-na">N/A</span>
          <span class="kpi-caption">Non scansionato</span>
        </a>
      <?php endif; ?>
      <div class="kpi-caption muted">
        <?= $e($t('Ultima scansione:')) ?> <?= $e($formatTimestamp($summary['last_vulnerability_scan_at'] ?? null)) ?>
      </div>
    </article>

    <article class="kpi-card <?= $actionableUnacked > 0 ? 'kpi-card-alert' : '' ?>">
      <div class="kpi-top">
        <span class="kpi-label">Actionable Unacked</span>
        <i class="fa-solid fa-bolt kpi-icon" aria-hidden="true"></i>
      </div>
      <a class="kpi-main-link" href="?page=events&amp;only_unacknowledged=1">
        <span class="kpi-value"><?= $actionableUnacked ?></span>
        <span class="kpi-caption"><?= $e($t('Nel periodo: {n}', ['n' => $actionableUnackedInRange])) ?></span>
      </a>
      <div class="kpi-secondary" title="<?= $e($ackPolicyHint) ?>">
        Background / Non-ACK: <strong><?= $backgroundUnacked ?></strong>
      </div>
      <div class="kpi-policy">
        <span class="badge kpi-policy-badge" title="<?= $e($ackPolicyHint) ?>">
          <i class="fa-solid fa-shield-halved" aria-hidden="true"></i>
          <?= $e($ackPolicyLabel) ?>
        </span>
      </div>
      <div class="kpi-action-row">
        <a class="btn btn-sm kpi-action-btn" href="?page=events&amp;only_unacknowledged=1">
          <i class="fa-solid fa-list-check" aria-hidden="true"></i> Rivedi eventi
        </a>
      </div>
    </article>
  </div>

  <div class="ops-grid">
    <section class="ops-panel">
      <div class="panel-header">
        <h3>Distribuzione Nodi</h3>
        <span class="muted"><?= $hostsTotal ?> host</span>
      </div>

      <?php if ($statusTotal > 0): ?>
        <div class="status-stack">
          <?php if ($hostsUp > 0): ?>
            <a class="status-seg status-seg-up" style="width: <?= number_format($statusPercent($hostsUp), 1) ?>%;"
               href="?page=hosts&amp;status=up"
               title="<?= $e($t('Attivi (up)')) ?>: <?= $hostsUp ?> (<?= number_format($statusPercent($hostsUp), 1) ?>%)"></a>
          <?php endif; ?>
          <?php if ($hostsDown > 0): ?>
            <a class="status-seg status-seg-down" style="width: <?= number_format($statusPercent($hostsDown), 1) ?>%;"
               href="?page=hosts&amp;status=down"
               title="<?= $e('Down') ?>: <?= $hostsDown ?> (<?= number_format($statusPercent($hostsDown), 1) ?>%)"></a>
          <?php endif; ?>
          <?php if ($hostsUnknown > 0): ?>
            <a class="status-seg status-seg-unknown" style="width: <?= number_format($statusPercent($hostsUnknown), 1) ?>%;"
               href="?page=hosts&amp;status=unknown"
               title="<?= $e($t('Sconosciuti')) ?>: <?= $hostsUnknown ?> (<?= number_format($statusPercent($hostsUnknown), 1) ?>%)"></a>
          <?php endif; ?>
        </div>
        <div class="status-legend">
          <a class="status-legend-item" href="?page=hosts&amp;status=up">
            <span class="legend-dot legend-dot-up"></span>
            <span><?= $e($t('Attivi (up)')) ?></span>
            <strong><?= $hostsUp ?></strong>
            <span class="muted">(<?= number_format($statusPercent($hostsUp), 1) ?>%)</span>
          </a>
          <a class="status-legend-item" href="?page=hosts&amp;status=down">
            <span class="legend-dot legend-dot-down"></span>
            <span>Down</span>
            <strong><?= $hostsDown ?></strong>
            <span class="muted">(<?= number_format($statusPercent($hostsDown), 1) ?>%)</span>
          </a>
          <a class="status-legend-item" href="?page=hosts&amp;status=unknown">
            <span class="legend-dot legend-dot-unknown"></span>
            <span><?= $e($t('Sconosciuti')) ?></span>
            <strong><?= $hostsUnknown ?></strong>
            <span class="muted">(<?= number_format($statusPercent($hostsUnknown), 1) ?>%)</span>
          </a>
        </div>
      <?php else: ?>
        <p class="muted">Nessun dato disponibile.</p>
      <?php endif; ?>
    </section>

    <section class="ops-panel needs-panel">
      <div class="panel-header">
        <h3>Richiede attenzione</h3>
        <?php if ($needsAttention): ?>
          <span class="badge badge-down"><?= count($needsAttention) ?></span>
        <?php endif; ?>
      </div>

      <?php if (!$needsAttention): ?>
        <p class="muted"><i class="fa-solid fa-circle-check" aria-hidden="true"></i> Nessuna criticità recente nel periodo selezionato.</p>
      <?php else: ?>
        <ul class="needs-list">
          <?php foreach ($needsAttention as $item): ?>
            <?php
              $kind = (string)($item['kind'] ?? '');
              $itemHostId = (int)($item['host_id'] ?? 0);
              $itemIp = (string)($item['ip_address'] ?? '');
              $itemHostname = trim((string)($item['hostname'] ?? ''));
              $itemWhen = $formatTimestamp($item['detected_at'] ?? null);
            ?>
            <?php if ($kind === 'event_spike'): ?>
              <?php
                $spikeType = (string)($item['event_type'] ?? '');
                $spikeCount = (int)($item['event_count'] ?? 0);
              ?>
              <li class="needs-item">
                <span class="badge"><?= $e($t('Picco')) ?></span>
                <div class="needs-item-body">
                  <div>
                    <a class="dashboard-host-link" href="?page=events&amp;q=<?= urlencode($spikeType) ?>">
                      <code><?= $e($spikeType) ?></code>
                    </a>
                    <strong>× <?= $spikeCount ?></strong>
                  </div>
                  <div class="muted needs-item-meta"><?= $e($t('Picco eventi nel periodo selezionato.')) ?></div>
                </div>
              </li>
            <?php else: ?>
              <li class="needs-item">
                <span class="badge <?= $kind === 'down' ? 'badge-down' : '' ?>">
                  <?= $kind === 'down' ? 'DOWN' : $e($t('Nuovo')) ?>
                </span>
                <div class="needs-item-body">
                  <div>
                    <a class="dashboard-host-link" href="?page=host_detail&amp;id=<?= $itemHostId ?>">
                      <code><?= $e($itemIp) ?></code>
                    </a>
                    <?php if ($itemHostname !== ''): ?>
                      <span class="muted"><?= $e($itemHostname) ?></span>
                    <?php endif; ?>
                  </div>
                  <div class="muted needs-item-meta">
                    <?php if ($kind === 'unclassified'): ?>
                      <?= $e($t('Nuovo IP non classificato')) ?>
                    <?php elseif (!empty($item['summary'])): ?>
                      <?= $e((string)$item['summary']) ?>
                    <?php endif; ?>
                    <?php if ($itemWhen !== '—'): ?>
                      · <?= $e($itemWhen) ?>
                    <?php endif; ?>
                  </div>
                </div>
              </li>
            <?php endif; ?>
          <?php endforeach; ?>
        </ul>
      <?php endif; ?>
    </section>
  </div>

  <div class="ops-grid">
    <section class="ops-panel">
      <div class="panel-header panel-header-wrap">
        <h3>IP attivi</h3>
        <input type="search" id="activeIpsSearch" class="compact-search"
               placeholder="Cerca per IP o hostname..." aria-label="Cerca per IP o hostname...">
      </div>

      <?php if (!$activeIps): ?>
        <p class="muted">Nessun IP attivo.</p>
      <?php else: ?>
        <table id="activeIpsTable" class="active-ips-table" data-initial-limit="<?= $activeIpsInitialLimit ?>">
          <thead>
            <tr>
              <th>IP</th>
              <th>Hostname</th>
              <th>Criticità</th>
              <th>Stato / ultimo ping</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($activeIps as $index => $ipItem): ?>
              <?php
                $ipAddr = (string)($ipItem['ip_address'] ?? '');
                $fullHostname = trim((string)($ipItem['hostname'] ?? ''));
                $shortName = $shortHostname($fullHostname, $ipAddr);
                $lastActivity = $formatTimestamp($ipItem['last_seen_at'] ?? ($ipItem['last_scanned_at'] ?? null));
                $itemStatus = (string)($ipItem['status'] ?? 'up');
                $itemCriticality = (string)($ipItem['criticality'] ?? 'normal');
                $itemCriticalityLabel = $criticalityLabels[$itemCriticality] ?? $itemCriticality;
                $isExtra = $index >= $activeIpsInitialLimit;
              ?>
              <tr class="active-ip-row"
                  data-ip="<?= $e($ipAddr) ?>"
                  data-hostname="<?= $e($fullHostname) ?>"
                  <?= $isExtra ? 'hidden data-extra="1"' : '' ?>>
                <td>
                  <a class="dashboard-host-link" href="?page=host_detail&amp;id=<?= (int)($ipItem['id'] ?? 0) ?>">
                    <code><?= $e($ipAddr) ?></code>
                  </a>
                </td>
                <td title="<?= $e($fullHostname) ?>"><?= $e($shortName) ?></td>
                <td>
                  <span class="badge crit-<?= $e($itemCriticality) ?>"><?= $e($t($itemCriticalityLabel)) ?></span>
                </td>
                <td>
                  <span class="badge badge-up"><?= $e($itemStatus) ?></span>
                  <span class="muted active-ip-time"><?= $e($lastActivity) ?></span>
                  <?php if (!empty($ipItem['in_maintenance'])): ?>
                    <?php $itemMaint = is_array($ipItem['maintenance_windows'][0] ?? null) ? $ipItem['maintenance_windows'][0] : []; ?>
                    <a class="badge badge-maintenance" href="?page=maintenance&amp;window_id=<?= (int)($itemMaint['id'] ?? 0) ?>"
                       title="<?= $e((string)($itemMaint['name'] ?? $t('Finestre di manutenzione'))) ?>">
                      <?= $e($t('In maintenance')) ?>
                    </a>
                  <?php endif; ?>
                </td>
              </tr>
            <?php endforeach; ?>
            <tr id="activeIpsNoMatch" hidden>
              <td colspan="4" class="muted">Nessun nodo corrisponde alla ricerca.</td>
            </tr>
          </tbody>
        </table>
        <div class="active-ips-footer">
          <button type="button" class="btn btn-sm" id="activeIpsToggle"
                  <?= count($activeIps) <= $activeIpsInitialLimit ? 'hidden' : '' ?>
                  data-show-all-label="<?= $e($t('Mostra tutti')) ?>"
                  data-show-less-label="<?= $e($t('Mostra meno')) ?>">
            <?= $e($t('Mostra tutti')) ?>
          </button>
          <span class="muted"><?= count($activeIps) ?> <?= $e($t('IP attivi')) ?></span>
        </div>
      <?php endif; ?>
    </section>

    <section class="ops-panel">
      <div class="panel-header">
        <h3>Top 10 Servizi Rilevati</h3>
      </div>

      <?php if (!$topServices): ?>
        <p class="muted">Nessun servizio rilevato.</p>
      <?php else: ?>
        <div class="service-bars">
          <?php foreach ($topServices as $svc): ?>
            <?php
              $svcName = (string)($svc['service_name'] ?? '');
              $svcPorts = (int)($svc['port_count'] ?? 0);
              $svcHosts = (int)($svc['host_count'] ?? 0);
              $svcTcp = (int)($svc['tcp_count'] ?? 0);
              $svcUdp = (int)($svc['udp_count'] ?? 0);
              $svcPct = $topServicesTotal > 0 ? round(($svcPorts / $topServicesTotal) * 100, 1) : 0.0;
              $barWidth = $topServicesTotal > 0 ? max(2.0, $svcPct) : 0.0;
              $svcTitle = $t('{service}: {ports} porte · {hosts} host (TCP {tcp} / UDP {udp})', [
                  'service' => $svcName,
                  'ports' => $svcPorts,
                  'hosts' => $svcHosts,
                  'tcp' => $svcTcp,
                  'udp' => $svcUdp,
              ]);
            ?>
            <a class="service-bar-row"
               href="?page=services&amp;service=<?= urlencode($svcName) ?>"
               title="<?= $e($svcTitle) ?>">
              <span class="service-bar-label"><code><?= $e($svcName) ?></code></span>
              <span class="service-bar-track" aria-hidden="true">
                <span class="service-bar-fill" style="width: <?= number_format($barWidth, 1) ?>%;"></span>
              </span>
              <span class="service-bar-value">
                <strong><?= $svcPorts ?></strong>
                <span class="muted">(<?= number_format($svcPct, 1) ?>%)</span>
              </span>
            </a>
          <?php endforeach; ?>
        </div>
      <?php endif; ?>
    </section>
  </div>
</div>

<div class="card">
  <h2>Host Critici — Disponibilità ultimi 30 giorni</h2>
  <?php if (!$criticalHosts): ?>
    <p class="muted">Nessun host classificato come critico.</p>
  <?php else: ?>
    <table>
      <thead>
        <tr>
          <th>Host</th>
          <th>Stato</th>
          <th>Monitor</th>
          <th>Disponibilità 30gg</th>
          <th>Storico giornaliero</th>
        </tr>
      </thead>
      <tbody>
        <?php foreach ($criticalHosts as $ch): ?>
          <?php
            $chId = (int)($ch['host_id'] ?? 0);
            $ip = (string)($ch['ip_address'] ?? '');
            $hostname = (string)($ch['hostname'] ?? '');
            $st = (string)($ch['status'] ?? 'unknown');
            $avail = $ch['availability_percent'] ?? null;
            $checks = (int)($ch['checks_total'] ?? 0);
          ?>
          <tr>
            <td>
              <a href="?page=host_detail&amp;id=<?= $chId ?>"><code><?= htmlspecialchars($ip, ENT_QUOTES, 'UTF-8') ?></code></a>
              <?php if ($hostname !== ''): ?>
                <br><span class="muted"><?= htmlspecialchars($hostname, ENT_QUOTES, 'UTF-8') ?></span>
              <?php endif; ?>
            </td>
            <td>
              <span class="badge <?= $st === 'up' ? 'badge-up' : ($st === 'down' ? 'badge-down' : '') ?>">
                <?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?>
              </span>
            </td>
            <td><?= (int)($ch['monitor_count'] ?? 0) ?></td>
            <td>
              <?php if ($avail === null): ?>
                <span class="muted">—</span>
              <?php else: ?>
                <strong><?= number_format((float)$avail, 1) ?>%</strong>
                <div class="muted"><?= $checks ?> check</div>
              <?php endif; ?>
            </td>
            <td>
              <div class="availability-history">
                <?php foreach ((array)($ch['daily'] ?? []) as $day): ?>
                  <?php
                    $dayStatus = (string)($day['status'] ?? 'nodata');
                    $dayAvail = $day['availability'];
                    $dayDate = (string)($day['date'] ?? '');
                    $dayChecks = (int)($day['checks'] ?? 0);
                    $tip = $dayAvail === null
                        ? $dayDate . ': nessun dato'
                        : $dayDate . ': ' . number_format((float)$dayAvail, 1) . '% (' . $dayChecks . ' check)';
                  ?>
                  <span class="avail-cell avail-<?= htmlspecialchars($dayStatus, ENT_QUOTES, 'UTF-8') ?>"
                        title="<?= htmlspecialchars($tip, ENT_QUOTES, 'UTF-8') ?>"></span>
                <?php endforeach; ?>
              </div>
              <div class="availability-range muted"><span>30 giorni fa</span><span>Oggi</span></div>
            </td>
          </tr>
        <?php endforeach; ?>
      </tbody>
    </table>
  <?php endif; ?>
</div>

<script src="/js/dashboard.js" defer></script>
