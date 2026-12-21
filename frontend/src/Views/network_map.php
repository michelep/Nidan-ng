<?php
/**
 * Vista "Network Map" di Nidan-ng: mappa gerarchica interattiva con semantic zoom,
 * clusterizzazione endpoint e ispezione on-demand.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var array<string, mixed> $myAcl */

$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$e = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

$initialRes = $api->request('GET', 'network-map/graph?scope_type=sites&limit=150');
$initialGraph = (!empty($initialRes['ok']) && is_array($initialRes['data'])) ? $initialRes['data'] : null;
$initialError = $initialGraph === null ? (string)($initialRes['error'] ?? $t('Errore caricamento Network Map.')) : '';

$i18n = [
    'loading' => $t('Caricamento mappa...'),
    'errorLoading' => $t('Errore caricamento Network Map.'),
    'noData' => $t('Nessun dato disponibile.'),
    'searchPlaceholder' => $t('Cerca IP, hostname, CIDR, sys_name...'),
    'search' => $t('Cerca'),
    'searching' => $t('Ricerca in corso...'),
    'noSearchResults' => $t('Nessun risultato.'),
    'graphView' => $t('Vista grafo'),
    'heatmapView' => $t('Heatmap reti'),
    'includeStale' => $t('Includi link stale'),
    'includeFdb' => $t('Includi FDB'),
    'depth' => $t('Profondità'),
    'overlay' => $t('Overlay'),
    'criticalityRisk' => $t('Criticità / Rischio'),
    'actionableUnacked' => 'Actionable Unacked',
    'blastRadius' => 'Blast Radius',
    'snmpStatus' => $t('Stato / errori SNMP'),
    'inMaintenance' => $t('In maintenance'),
    'maintenanceWindows' => $t('Finestre di manutenzione'),
    'viewMaintenance' => $t('Apri finestra di manutenzione'),
    'reload' => $t('Ricarica'),
    'selectHint' => $t('Seleziona un nodo o un arco'),
    'detail' => $t('Dettaglio'),
    'node' => $t('Nodo'),
    'edge' => $t('Arco'),
    'open' => $t('Apri'),
    'openTopology' => $t('Apri topologia'),
    'openNetworks' => $t('Apri reti'),
    'expandCluster' => $t('Espandi cluster'),
    'hostDetail' => $t('Apri scheda nodo'),
    'reviewEvents' => $t('Rivedi eventi'),
    'ip' => 'IP',
    'hostname' => 'Hostname',
    'deviceRole' => $t('Ruolo dispositivo'),
    'criticality' => $t('Criticità'),
    'risk' => $t('Rischio'),
    'status' => $t('Stato'),
    'site' => $t('Sito'),
    'network' => $t('Rete'),
    'interfacesPorts' => $t('Interfacce / porte'),
    'recentEvents' => $t('Eventi non gestiti recenti'),
    'noEvents' => $t('Nessun evento non gestito.'),
    'noInterfaces' => $t('Nessuna interfaccia/porta disponibile.'),
    'protocol' => $t('Protocollo'),
    'localIf' => $t('Interfaccia locale'),
    'remotePort' => $t('Porta remota'),
    'remoteSysName' => $t('SysName remoto'),
    'remoteChassis' => $t('Chassis remoto'),
    'staleCount' => 'Stale count',
    'lastSeen' => $t('Ultimo avvistamento'),
    'truncated' => $t('Troncato'),
    'limitReached' => $t('Limite raggiunto: affina ricerca o filtri.'),
    'fallback' => $t('Fallback'),
    'spike' => $t('Picco'),
    'blastHint' => $t('Seleziona un nodo DOWN per Blast Radius.'),
    'blastCount' => $t('Blast Radius: {n} nodi a valle evidenziati'),
    'down' => 'DOWN',
    'degraded' => $t('Degradato'),
    'up' => 'UP',
    'unknown' => $t('Sconosciuto'),
    'unassignedSite' => $t('Non assegnato / Nessun sito'),
    'unlinked' => $t('Unlinked / Subnet fallback'),
    'otherDevices' => $t('Altri dispositivi'),
    'server' => 'Server',
    'workstation' => 'Workstation',
    'iot' => 'IoT',
    'other' => $t('Altro'),
    'nodes' => $t('Nodi'),
    'edges' => $t('Archi'),
    'noGraphElements' => $t('Nessun elemento da mostrare in questa vista.'),
    'fallbackSitesWarning' => $t('Estensioni siti/topologia non disponibili: uso fallback scan_networks + hosts.'),
    'fallbackQueryWarning' => $t('Schema esteso non disponibile o query fallita: uso fallback scan_networks + hosts.'),
];
?>
<div id="networkMapPage" class="network-map-page" data-api-endpoint="/network_map_api.php">
  <div class="card map-shell">
    <div class="map-header">
      <div class="map-heading">
        <h2>Network Map</h2>
        <nav id="mapBreadcrumb" class="map-breadcrumb" aria-label="Breadcrumb"></nav>
      </div>
      <div class="map-actions">
        <form id="mapSearchForm" class="map-search" role="search">
          <input type="search" id="mapSearchInput" autocomplete="off"
                 placeholder="<?= $e($i18n['searchPlaceholder']) ?>"
                 aria-label="<?= $e($i18n['searchPlaceholder']) ?>" minlength="2">
          <button type="submit" class="btn btn-sm"><?= $e($i18n['search']) ?></button>
        </form>
        <button type="button" class="btn btn-sm" id="mapReload">
          <i class="fa-solid fa-rotate" aria-hidden="true"></i> <?= $e($i18n['reload']) ?>
        </button>
      </div>
    </div>
    <div id="mapSearchResults" class="map-search-results" role="list" hidden></div>

    <div class="map-toolbar">
      <div class="map-toggle-group" role="group" aria-label="<?= $e($i18n['overlay']) ?>">
        <span class="map-toolbar-label"><?= $e($i18n['overlay']) ?></span>
        <label class="checkbox-inline">
          <input type="checkbox" id="overlayCriticality" class="checkbox-auto" checked>
          <span><?= $e($i18n['criticalityRisk']) ?></span>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" id="overlayAck" class="checkbox-auto">
          <span><?= $e($i18n['actionableUnacked']) ?></span>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" id="overlayBlast" class="checkbox-auto">
          <span><?= $e($i18n['blastRadius']) ?></span>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" id="overlaySnmp" class="checkbox-auto">
          <span><?= $e($i18n['snmpStatus']) ?></span>
        </label>
      </div>
      <div class="map-filters">
        <label class="checkbox-inline">
          <input type="checkbox" id="mapIncludeStale" class="checkbox-auto" checked>
          <span><?= $e($i18n['includeStale']) ?></span>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" id="mapIncludeFdb" class="checkbox-auto" checked>
          <span><?= $e($i18n['includeFdb']) ?></span>
        </label>
        <label class="map-depth-label"><?= $e($i18n['depth']) ?>
          <select id="mapDepth" aria-label="<?= $e($i18n['depth']) ?>">
            <option value="1">1</option>
            <option value="2">2</option>
          </select>
        </label>
        <div class="map-view-switch" role="group" aria-label="<?= $e($i18n['graphView']) ?> / <?= $e($i18n['heatmapView']) ?>">
          <button type="button" class="btn btn-sm btn-primary" data-map-mode="graph" aria-pressed="true"><?= $e($i18n['graphView']) ?></button>
          <button type="button" class="btn btn-sm" data-map-mode="heatmap" aria-pressed="false"><?= $e($i18n['heatmapView']) ?></button>
        </div>
      </div>
      <div class="map-status-line">
        <span id="mapSummary" class="muted"></span>
        <span id="mapTruncated" class="badge badge-down" hidden><?= $e($i18n['truncated']) ?></span>
        <span id="mapFallback" class="badge" hidden><?= $e($i18n['fallback']) ?></span>
      </div>
    </div>
    <div id="mapWarnings" class="alert alert-err" hidden></div>

    <div class="map-stage">
      <div id="networkMapCanvas" class="network-map-canvas" role="application" aria-label="Network Map"></div>
      <div id="networkMapHeatmap" class="network-map-heatmap" hidden></div>
      <aside id="networkMapSidePanel" class="network-map-side-panel" aria-label="<?= $e($i18n['detail']) ?>" aria-live="polite">
        <h3 id="mapPanelTitle"><?= $e($i18n['detail']) ?></h3>
        <div id="mapPanelContent"><p class="muted"><?= $e($i18n['selectHint']) ?></p></div>
      </aside>
    </div>
    <div class="map-legend" aria-hidden="true">
      <span><i class="map-dot dot-site"></i>Site</span>
      <span><i class="map-dot dot-network"></i>Network</span>
      <span><i class="map-dot dot-infra"></i>Network device</span>
      <span><i class="map-dot dot-cluster"></i>Cluster</span>
      <span><i class="map-dot dot-down"></i>DOWN</span>
      <span><i class="map-dot dot-degraded"></i>Degraded</span>
    </div>
  </div>

  <script type="application/json" id="networkMapInitial"><?= json_encode($initialGraph, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?></script>
  <script type="application/json" id="networkMapI18n"><?= json_encode($i18n, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?></script>
  <script type="application/json" id="networkMapInitialError"><?= json_encode($initialError, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?></script>
  <script src="/js/cytoscape.min.js" defer></script>
  <script src="/js/network_map.js" defer></script>
</div>
