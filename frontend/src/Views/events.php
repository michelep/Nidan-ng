<?php
/**
 * Vista dedicata agli Eventi di Rete di Nidan-ng.
 *
 * Elenca gli eventi del change detector in una tabella paginata (25 righe per pagina),
 * con ricerca tra i campi e ordinamento per colonna.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var array<string, mixed> $myAcl */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteEvents = !empty($perms['dashboard']['write']) || !empty($myAcl['is_admin']);

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $eventAction = (string)($_POST['event_action'] ?? '');
    if ($eventAction === 'ack_all') {
        if (!$canWriteEvents) {
            $flashError = 'Non hai i permessi per la presa visione degli eventi.';
        } else {
            $res = $api->request('POST', 'events/ack-all');
            if (!empty($res['ok']) && is_array($res['data'])) {
                $ackCount = (int)($res['data']['count'] ?? $res['data']['acknowledged'] ?? 0);
                $flashSuccess = "Eventi segnati come gestiti: {$ackCount}.";
            } else {
                $flashError = 'Errore presa visione eventi: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    } elseif ($eventAction === 'ack') {
        $ackEventId = (int)($_POST['event_id'] ?? 0);
        if (!$canWriteEvents) {
            $flashError = 'Non hai i permessi per la presa visione degli eventi.';
        } elseif ($ackEventId <= 0) {
            $flashError = 'ID evento non valido.';
        } else {
            $res = $api->request('POST', "events/{$ackEventId}/ack");
            if (!empty($res['ok'])) {
                $flashSuccess = "Evento #{$ackEventId} segnato come gestito.";
            } else {
                $flashError = 'Errore presa visione evento: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    }
}

$perPage = 25;
$search = trim((string)($_GET['q'] ?? ''));
$onlyUnacknowledged = ((string)($_GET['only_unacknowledged'] ?? '')) === '1';

$allowedSorts = ['id', 'detected_at', 'event_type', 'network_name', 'ip_address', 'summary'];
$sort = (string)($_GET['sort'] ?? 'detected_at');
if (!in_array($sort, $allowedSorts, true)) {
    $sort = 'detected_at';
}
$dir = strtolower((string)($_GET['dir'] ?? 'desc')) === 'asc' ? 'asc' : 'desc';
$currentPage = max(1, (int)($_GET['pg'] ?? 1));

$buildUrl = function (array $overrides = []) use ($search, $sort, $dir, $onlyUnacknowledged): string {
    $base = [
        'page' => 'events',
        'q' => $search,
        'sort' => $sort,
        'dir' => $dir,
        'only_unacknowledged' => $onlyUnacknowledged ? '1' : '',
    ];
    $merged = array_merge($base, $overrides);
    $merged = array_filter($merged, static function ($value): bool {
        return $value !== '' && $value !== null;
    });
    return '?' . http_build_query($merged);
};

$fetchEvents = function (int $page) use ($api, $perPage, $search, $sort, $dir, $onlyUnacknowledged): array {
    $params = [
        'limit' => $perPage,
        'offset' => ($page - 1) * $perPage,
        'sort' => $sort,
        'dir' => $dir,
    ];
    if ($onlyUnacknowledged) {
        $params['only_unacknowledged'] = 1;
    }
    if ($search !== '') {
        $params['q'] = $search;
    }
    $res = $api->request('GET', 'events/paged?' . http_build_query($params));
    if (!empty($res['ok']) && is_array($res['data'])) {
        return [
            'items' => (array)($res['data']['items'] ?? []),
            'total' => (int)($res['data']['total'] ?? 0),
        ];
    }
    return ['items' => [], 'total' => 0];
};

$result = $fetchEvents($currentPage);
$events = $result['items'];
$total = $result['total'];
$totalPages = max(1, (int)ceil($total / $perPage));
if ($currentPage > $totalPages) {
    $currentPage = $totalPages;
    $result = $fetchEvents($currentPage);
    $events = $result['items'];
    $total = $result['total'];
}

$sortColumns = [
    'id' => 'ID',
    'detected_at' => 'Data / Ora',
    'event_type' => 'Tipo',
    'network_name' => 'Rete',
    'ip_address' => 'Host / Porta',
    'summary' => 'Descrizione',
];

$sortLink = function (string $column) use ($sort, $dir, $buildUrl): array {
    $isActive = ($sort === $column);
    $nextDir = ($isActive && $dir === 'asc') ? 'desc' : 'asc';
    $indicator = $isActive ? ($dir === 'asc' ? '▲' : '▼') : '↕';
    $classes = 'sortable' . ($isActive ? ($dir === 'asc' ? ' sorted-asc' : ' sorted-desc') : '');
    return [
        'url' => $buildUrl(['sort' => $column, 'dir' => $nextDir]),
        'indicator' => $indicator,
        'class' => $classes,
    ];
};
?>
<div class="card">
  <div class="section-header-between">
    <h2 style="margin:0;">Eventi di Rete</h2>
  </div>

  <div class="events-toolbar">
    <form method="get">
      <input type="hidden" name="page" value="events">
      <input type="hidden" name="sort" value="<?= htmlspecialchars($sort, ENT_QUOTES, 'UTF-8') ?>">
      <input type="hidden" name="dir" value="<?= htmlspecialchars($dir, ENT_QUOTES, 'UTF-8') ?>">
      <input type="search" name="q" value="<?= htmlspecialchars($search, ENT_QUOTES, 'UTF-8') ?>"
             placeholder="Cerca negli eventi (ID, data, tipo, host, descrizione...)" aria-label="Cerca eventi">
      <label class="checkbox-inline events-unack-filter">
        <input type="checkbox" name="only_unacknowledged" value="1" class="checkbox-auto"
               <?= $onlyUnacknowledged ? 'checked' : '' ?>>
        <span>Solo Non Gestiti</span>
      </label>
      <button type="submit" class="btn">Cerca</button>
      <?php if ($search !== '' || $onlyUnacknowledged): ?>
        <a class="btn btn-sm" href="?page=events">Reset</a>
      <?php endif; ?>
    </form>
    <?php if ($canWriteEvents): ?>
      <form method="post" class="inline-form">
        <input type="hidden" name="event_action" value="ack_all">
        <button type="submit" class="btn btn-sm">
          <i class="fa-solid fa-check-double" aria-hidden="true"></i> Presa visione a tutti
        </button>
      </form>
    <?php endif; ?>
  </div>

  <table id="eventsTable">
    <thead>
      <tr>
        <?php foreach ($sortColumns as $column => $label): ?>
          <?php $link = $sortLink($column); ?>
          <th class="<?= $link['class'] ?>">
            <a href="<?= htmlspecialchars($link['url'], ENT_QUOTES, 'UTF-8') ?>">
              <?= htmlspecialchars($label, ENT_QUOTES, 'UTF-8') ?>
              <span class="sort-indicator"><?= $link['indicator'] ?></span>
            </a>
          </th>
        <?php endforeach; ?>
        <th>ACK</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($events as $ev): ?>
        <?php
          $evId = (int)($ev['id'] ?? 0);
          $detectedRaw = (string)($ev['detected_at'] ?? '');
          $detectedDisplay = $detectedRaw !== '' ? str_replace('T', ' ', substr($detectedRaw, 0, 19)) : '-';
          $evHostId = (int)($ev['host_id'] ?? 0);
          $portInfoRaw = !empty($ev['port_number'])
              ? (string)($ev['ip_address'] ?? '') . ':' . (string)$ev['port_number'] . '/' . (string)($ev['protocol'] ?? '')
              : (string)($ev['ip_address'] ?? '');
          $portInfoHtml = '<code>' . htmlspecialchars($portInfoRaw, ENT_QUOTES, 'UTF-8') . '</code>';
          if ($evHostId > 0) {
              $portInfoHtml = '<a class="dashboard-host-link" href="?page=host_detail&amp;id=' . $evHostId . '">' . $portInfoHtml . '</a>';
          }
          $evRequiresAck = !empty($ev['requires_ack']);
          $evAcknowledged = !empty($ev['acknowledged']);
        ?>
        <tr>
          <td><code>#<?= $evId ?></code></td>
          <td><?= htmlspecialchars($detectedDisplay, ENT_QUOTES, 'UTF-8') ?></td>
          <td><code><?= htmlspecialchars((string)($ev['event_type'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></td>
          <td>
            <?php $evNetworkName = trim((string)($ev['network_name'] ?? '')); ?>
            <?= $evNetworkName !== '' ? htmlspecialchars($evNetworkName, ENT_QUOTES, 'UTF-8') : '<span class="muted">—</span>' ?>
          </td>
          <td><?= $portInfoHtml ?></td>
          <td><?= htmlspecialchars((string)($ev['summary'] ?? ''), ENT_QUOTES, 'UTF-8') ?></td>
          <td>
            <?php if ($evAcknowledged): ?>
              <span class="badge badge-up">Gestito</span>
            <?php elseif ($evRequiresAck): ?>
              <?php if ($canWriteEvents): ?>
                <form method="post" class="inline-form">
                  <input type="hidden" name="event_action" value="ack">
                  <input type="hidden" name="event_id" value="<?= $evId ?>">
                  <button type="submit" class="btn btn-sm" title="Presa visione evento #<?= $evId ?>">
                    <i class="fa-solid fa-check" aria-hidden="true"></i> Presa Visione
                  </button>
                </form>
              <?php else: ?>
                <span class="badge badge-down">Da gestire</span>
              <?php endif; ?>
            <?php else: ?>
              <span class="muted" title="Non richiede ACK">—</span>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$events): ?>
        <tr><td colspan="7" class="muted">Nessun evento trovato.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>

  <div class="pagination">
    <span class="muted">Pagina <?= $currentPage ?> di <?= $totalPages ?> — <?= $total ?> eventi</span>
    <?php if ($currentPage > 1): ?>
      <a class="btn btn-sm" href="<?= htmlspecialchars($buildUrl(['pg' => $currentPage - 1]), ENT_QUOTES, 'UTF-8') ?>">‹ Prec</a>
    <?php endif; ?>
    <?php $startPage = max(1, $currentPage - 2); $endPage = min($totalPages, $currentPage + 2); ?>
    <?php for ($p = $startPage; $p <= $endPage; $p++): ?>
      <a class="btn btn-sm <?= $p === $currentPage ? 'btn-primary' : '' ?>" href="<?= htmlspecialchars($buildUrl(['pg' => $p]), ENT_QUOTES, 'UTF-8') ?>"><?= $p ?></a>
    <?php endfor; ?>
    <?php if ($currentPage < $totalPages): ?>
      <a class="btn btn-sm" href="<?= htmlspecialchars($buildUrl(['pg' => $currentPage + 1]), ENT_QUOTES, 'UTF-8') ?>">Succ ›</a>
    <?php endif; ?>
  </div>
</div>
