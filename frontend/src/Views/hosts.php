<?php
// src/Views/hosts.php
declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
$tagFilter = trim((string)($_GET['tag'] ?? ''));
$statusFilter = strtolower(trim((string)($_GET['status'] ?? 'up')));
if (!in_array($statusFilter, ['up', 'down', 'unknown', 'all'], true)) {
    $statusFilter = 'up';
}
$params = [];
if ($statusFilter !== 'all') {
    $params[] = 'status=' . urlencode($statusFilter);
}
if ($tagFilter !== '') {
    $params[] = 'tag=' . urlencode($tagFilter);
}
if ((string)($_GET['forgotten'] ?? '') === '1') {
    $flashSuccess = 'Nodo dimenticato e dati associati eliminati.';
}
$res = $api->request('GET', 'hosts' . ($params ? '?' . implode('&', $params) : ''));
$hosts = ($res['ok'] && is_array($res['data'])) ? $res['data'] : [];
$criticalityLabels = [
    'critical' => 'Critico',
    'important' => 'Importante',
    'relevant' => 'Rilevante',
    'normal' => 'Normale',
    'negligible' => 'Trascurabile',
];
?>
<div class="card">
  <h2>Nodi di Rete</h2>
  <p class="muted">Filtra i nodi di rete per stato e tag.</p>

  <div class="hosts-toolbar">
    <form method="get" class="hosts-tag-form">
      <input type="hidden" name="page" value="hosts">
      <select name="status" aria-label="Filtra per stato">
        <option value="all" <?= $statusFilter === 'all' ? 'selected' : '' ?>>Tutti</option>
        <option value="up" <?= $statusFilter === 'up' ? 'selected' : '' ?>>UP</option>
        <option value="down" <?= $statusFilter === 'down' ? 'selected' : '' ?>>DOWN</option>
        <option value="unknown" <?= $statusFilter === 'unknown' ? 'selected' : '' ?>>Sconosciuto</option>
      </select>
      <input type="text" name="tag" value="<?= htmlspecialchars($tagFilter, ENT_QUOTES, 'UTF-8') ?>" placeholder="Filtra per tag (es. prod)" aria-label="Filtra per tag">
      <button type="submit" class="btn">Filtra</button>
    </form>
    <div class="hosts-search">
      <input type="search" id="hostsSearch" placeholder="Cerca per IP o hostname..." aria-label="Cerca nodi per IP o hostname">
    </div>
  </div>

  <table id="hostsTable">
    <thead>
      <tr>
        <th class="sortable" data-sort="ip">IP <span class="sort-indicator">↕</span></th>
        <th class="sortable" data-sort="text">Hostname <span class="sort-indicator">↕</span></th>
        <th class="sortable" data-sort="text">Criticità <span class="sort-indicator">↕</span></th>
        <th class="sortable" data-sort="text">Stato <span class="sort-indicator">↕</span></th>
        <th class="sortable" data-sort="text">Tag <span class="sort-indicator">↕</span></th>
        <th class="sortable" data-sort="number">Porte Aperte <span class="sort-indicator">↕</span></th>
        <th class="sortable" data-sort="text">Ultima Scansione <span class="sort-indicator">↕</span></th>
        <th>Scheda</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($hosts as $h): ?>
        <?php
          $ip = (string)($h['ip_address'] ?? '');
          $hostname = (string)($h['hostname'] ?? '');
          $lastScanRaw = (string)($h['last_scanned_at'] ?? '');
          $lastScanDisplay = $lastScanRaw !== '' ? str_replace('T', ' ', substr($lastScanRaw, 0, 19)) : '-';
        ?>
        <tr class="host-row"
            data-ip="<?= htmlspecialchars($ip, ENT_QUOTES, 'UTF-8') ?>"
            data-hostname="<?= htmlspecialchars($hostname, ENT_QUOTES, 'UTF-8') ?>">
          <td><code><?= htmlspecialchars($ip, ENT_QUOTES, 'UTF-8') ?></code></td>
          <td>
            <?php if ($hostname !== ''): ?>
              <a class="hostname-link" href="?page=host_detail&amp;id=<?= (int)($h['id'] ?? 0) ?>"><?= htmlspecialchars($hostname, ENT_QUOTES, 'UTF-8') ?></a>
            <?php else: ?>
              <span class="muted">-</span>
            <?php endif; ?>
          </td>
          <td>
            <?php $crit = (string)($h['criticality'] ?? 'normal'); ?>
            <span class="badge crit-<?= htmlspecialchars($crit, ENT_QUOTES, 'UTF-8') ?>">
              <?= htmlspecialchars($criticalityLabels[$crit] ?? $crit, ENT_QUOTES, 'UTF-8') ?>
            </span>
          </td>
          <td>
            <?php $st = (string)($h['status'] ?? 'unknown'); ?>
            <span class="badge <?= $st === 'up' ? 'badge-up' : ($st === 'down' ? 'badge-down' : '') ?>"><?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?></span>
          </td>
          <td>
            <?php foreach ((array)($h['tags'] ?? []) as $t): ?>
              <span class="badge"><?= htmlspecialchars((string)($t['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
            <?php endforeach; ?>
          </td>
          <td><?= (int)($h['open_ports_count'] ?? 0) ?></td>
          <td><?= htmlspecialchars($lastScanDisplay, ENT_QUOTES, 'UTF-8') ?></td>
          <td><a href="?page=host_detail&id=<?= (int)$h['id'] ?>" class="btn btn-sm">Dettaglio</a></td>
        </tr>
      <?php endforeach; ?>
      <tr id="hostsNoResults" class="no-results-row"<?= $hosts ? ' style="display:none;"' : '' ?>>
        <td colspan="8" class="muted">Nessun nodo attivo trovato.</td>
      </tr>
    </tbody>
  </table>
</div>
<script src="/js/hosts.js" defer></script>
