<?php
/**
 * Vista "Service Tag Cloud" di Nidan-ng.
 *
 * Mostra i servizi rilevati come bolle colorate (dimensione proporzionale al numero
 * di host). Cliccando una bolla si apre un modale con l'elenco paginato dei nodi.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var array<string, mixed> $myAcl */

$selectedService = strtolower(trim((string)($_GET['service'] ?? '')));
$cloudRes = $api->request('GET', 'services/cloud');
$services = (!empty($cloudRes['ok']) && is_array($cloudRes['data'])) ? $cloudRes['data'] : [];

$maxHostCount = 1;
foreach ($services as $svc) {
    $maxHostCount = max($maxHostCount, (int)($svc['host_count'] ?? 0));
}

$tr = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $text): string => htmlspecialchars($text, ENT_QUOTES, 'UTF-8');

$serviceModalTitle = $tr('Host con servizio');
$serviceLoading = $tr('Caricamento nodi...');
$serviceEmpty = $tr('Nessun host con questo servizio aperto.');
$serviceError = $tr('Errore caricamento nodi.');
$serviceNetworkError = $tr('Errore di comunicazione con il server.');
$servicePageTemplate = $tr('Pagina {page} di {pages} — {total} host');
?>
<div class="card">
  <h2>Service Tag Cloud</h2>
  <p class="muted">
    Tutti i servizi rilevati sui nodi. Dimensione e colore delle bolle variano in base al numero di host:
    clicca una bolla per vedere i nodi interessati.
  </p>

  <?php if (!$services): ?>
    <p class="muted">Nessun servizio rilevato. Esegui una scansione per popolare l'inventario.</p>
  <?php else: ?>
    <div class="service-cloud">
      <?php foreach ($services as $svc): ?>
        <?php
          $serviceName = (string)($svc['service_name'] ?? '');
          $hostCount = (int)($svc['host_count'] ?? 0);
          $portCount = (int)($svc['port_count'] ?? 0);
          $ratio = max(0.0, min(1.0, $maxHostCount > 0 ? ($hostCount / $maxHostCount) : 0.0));
          $bubbleSize = (int) round(82 + 82 * sqrt($ratio));
          $fontSize = 0.74 + 0.36 * sqrt($ratio);
          $hue = (int) (crc32($serviceName) % 360);
          $title = $tr('{service}: {hosts} host, {ports} porte', [
              'service' => $serviceName,
              'hosts' => $hostCount,
              'ports' => $portCount,
          ]);
        ?>
        <button type="button" class="service-bubble"
                data-service-hosts="<?= $esc($serviceName) ?>"
                style="--bubble-size: <?= $bubbleSize ?>px; --bubble-hue: <?= $hue ?>; --bubble-font: <?= number_format($fontSize, 2) ?>rem;"
                title="<?= $esc($title) ?>">
          <span class="service-bubble-name"><?= $esc($serviceName) ?></span>
          <span class="service-bubble-count"><?= $hostCount ?> host</span>
        </button>
      <?php endforeach; ?>
    </div>
  <?php endif; ?>
</div>

<dialog id="modal-service-hosts" class="modal" aria-labelledby="modal-service-hosts-title"
        data-initial-service="<?= $esc($selectedService) ?>"
        data-page-template="<?= $esc($servicePageTemplate) ?>"
        data-label-error="<?= $esc($serviceError) ?>"
        data-label-network-error="<?= $esc($serviceNetworkError) ?>">
  <div class="modal-header">
    <h3 id="modal-service-hosts-title"><?= $esc($serviceModalTitle) ?> <code id="serviceHostsServiceName"></code></h3>
    <button type="button" class="modal-close" data-close-modal aria-label="Chiudi">×</button>
  </div>
  <div class="modal-body">
    <p id="serviceHostsLoading" class="muted"><?= $esc($serviceLoading) ?></p>
    <div id="serviceHostsError" class="alert alert-err" hidden></div>
    <p id="serviceHostsEmpty" class="muted" hidden><?= $esc($serviceEmpty) ?></p>
    <div id="serviceHostsTableWrap" hidden>
      <table id="serviceHostsTable">
        <thead>
          <tr>
            <th>IP</th>
            <th>Hostname</th>
            <th>Stato</th>
            <th>Porte / Daemon</th>
          </tr>
        </thead>
        <tbody id="serviceHostsTableBody"></tbody>
      </table>
      <div class="pagination" id="serviceHostsPagination">
        <span class="muted" id="serviceHostsPageInfo"></span>
        <button type="button" class="btn btn-sm" id="serviceHostsPrev">‹ Prec</button>
        <span id="serviceHostsPageButtons" style="display:inline-flex; gap:6px;"></span>
        <button type="button" class="btn btn-sm" id="serviceHostsNext">Succ ›</button>
      </div>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close-modal>Chiudi</button>
    </div>
  </div>
</dialog>
<script src="/js/modals.js" defer></script>
<script src="/js/services.js" defer></script>
