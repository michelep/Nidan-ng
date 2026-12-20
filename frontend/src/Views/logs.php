<?php
declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
$filterAction = trim((string)($_GET['log_action'] ?? ''));
$filterUser = trim((string)($_GET['log_user'] ?? ''));
$filterEntity = trim((string)($_GET['log_entity'] ?? ''));

$params = ['limit=250'];
if ($filterAction !== '') {
    $params[] = 'action=' . urlencode($filterAction);
}
if ($filterUser !== '') {
    $params[] = 'username=' . urlencode($filterUser);
}
if ($filterEntity !== '') {
    $params[] = 'entity_type=' . urlencode($filterEntity);
}

$endpoint = 'logs' . ($params ? '?' . implode('&', $params) : '');
$res = $api->request('GET', $endpoint);
$logs = ($res['ok'] && is_array($res['data'])) ? $res['data'] : [];
?>
<div class="card">
  <h2>Log delle Azioni</h2>
  <p class="muted">Registro cronologico delle operazioni eseguite sulla piattaforma.</p>

  <form method="get" class="grid-2" style="grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); align-items: end;">
    <input type="hidden" name="page" value="logs">
    <label>Azione
      <input type="text" name="log_action" value="<?= htmlspecialchars($filterAction, ENT_QUOTES, 'UTF-8') ?>" placeholder="es. network.create">
    </label>
    <label>Utente
      <input type="text" name="log_user" value="<?= htmlspecialchars($filterUser, ENT_QUOTES, 'UTF-8') ?>" placeholder="es. admin">
    </label>
    <label>Entità
      <input type="text" name="log_entity" value="<?= htmlspecialchars($filterEntity, ENT_QUOTES, 'UTF-8') ?>" placeholder="es. network, schedule">
    </label>
    <div style="margin-bottom: 12px; display: flex; gap: 8px;">
      <button type="submit" class="btn btn-primary">Filtra</button>
      <a href="?page=logs" class="btn">Reset</a>
    </div>
  </form>

  <table>
    <thead>
      <tr>
        <th>Data / Ora</th>
        <th>Utente</th>
        <th>Azione</th>
        <th>Entità</th>
        <th>Descrizione</th>
        <th>IP Origine</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($logs as $row): ?>
        <tr>
          <td><?= htmlspecialchars((string)($row['created_at'] ?? ''), ENT_QUOTES, 'UTF-8') ?></td>
          <td><strong><?= htmlspecialchars((string)($row['username'] ?? 'sistema'), ENT_QUOTES, 'UTF-8') ?></strong></td>
          <td><span class="badge"><?= htmlspecialchars((string)($row['action'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span></td>
          <td>
            <?php if (!empty($row['entity_type'])): ?>
              <code><?= htmlspecialchars((string)$row['entity_type'] . (!empty($row['entity_id']) ? '#' . $row['entity_id'] : ''), ENT_QUOTES, 'UTF-8') ?></code>
            <?php else: ?>
              <span class="muted">-</span>
            <?php endif; ?>
          </td>
          <td>
            <?= htmlspecialchars((string)($row['description'] ?? ''), ENT_QUOTES, 'UTF-8') ?>
            <?php if (!empty($row['metadata_json']) && is_array($row['metadata_json'])): ?>
              <div class="muted"><code><?= htmlspecialchars(json_encode($row['metadata_json'], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?></code></div>
            <?php endif; ?>
          </td>
          <td><code><?= htmlspecialchars((string)($row['ip_address'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></code></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$logs): ?>
        <tr><td colspan="6" class="muted">Nessun log trovato per i filtri selezionati.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>
