<?php
declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
$filterAction = trim((string)($_GET['log_action'] ?? ''));
$filterUser = trim((string)($_GET['log_user'] ?? ''));
$filterEntity = trim((string)($_GET['log_entity'] ?? ''));
$perPage = 25;
$currentPage = max(1, (int)($_GET['pg'] ?? 1));
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

$buildEndpoint = static function (int $page) use ($filterAction, $filterUser, $filterEntity, $perPage): string {
    $params = [
        'limit' => $perPage,
        'offset' => max(0, ($page - 1) * $perPage),
    ];
    if ($filterAction !== '') {
        $params['action'] = $filterAction;
    }
    if ($filterUser !== '') {
        $params['username'] = $filterUser;
    }
    if ($filterEntity !== '') {
        $params['entity_type'] = $filterEntity;
    }
    return 'logs/paged?' . http_build_query($params);
};

$fetchPage = static function (int $page) use ($api, $buildEndpoint): array {
    $res = $api->request('GET', $buildEndpoint($page));
    if (!empty($res['ok']) && is_array($res['data'])) {
        return [
            'items' => is_array($res['data']['items'] ?? null) ? $res['data']['items'] : [],
            'total' => (int)($res['data']['total'] ?? 0),
        ];
    }
    return ['items' => [], 'total' => 0];
};

$result = $fetchPage($currentPage);
$logs = $result['items'];
$total = $result['total'];
$totalPages = max(1, (int)ceil($total / $perPage));
if ($currentPage > $totalPages) {
    $currentPage = $totalPages;
    $result = $fetchPage($currentPage);
    $logs = $result['items'];
    $total = $result['total'];
    $totalPages = max(1, (int)ceil($total / $perPage));
}

$buildUrl = static function (array $overrides = []) use ($filterAction, $filterUser, $filterEntity): string {
    $params = ['page' => 'logs'];
    if ($filterAction !== '') {
        $params['log_action'] = $filterAction;
    }
    if ($filterUser !== '') {
        $params['log_user'] = $filterUser;
    }
    if ($filterEntity !== '') {
        $params['log_entity'] = $filterEntity;
    }
    $params = array_merge($params, $overrides);
    $params = array_filter($params, static fn($value): bool => $value !== null && $value !== '');
    return '?' . http_build_query($params);
};
?>
<div class="card">
  <h2><?= $esc($t('Logs')) ?></h2>
  <p class="muted"><?= $esc($t('Registro cronologico delle operazioni eseguite sulla piattaforma.')) ?></p>

  <form method="get" class="grid-2" style="grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); align-items: end;">
    <input type="hidden" name="page" value="logs">
    <label><?= $esc($t('Azione')) ?>
      <input type="text" name="log_action" value="<?= $esc($filterAction) ?>" placeholder="<?= $esc($t('es. network.create')) ?>">
    </label>
    <label><?= $esc($t('Utente')) ?>
      <input type="text" name="log_user" value="<?= $esc($filterUser) ?>" placeholder="<?= $esc($t('es. admin')) ?>">
    </label>
    <label><?= $esc($t('Entità')) ?>
      <input type="text" name="log_entity" value="<?= $esc($filterEntity) ?>" placeholder="<?= $esc($t('es. network, schedule')) ?>">
    </label>
    <div style="margin-bottom: 12px; display: flex; gap: 8px;">
      <button type="submit" class="btn btn-primary"><?= $esc($t('Filtra')) ?></button>
      <a href="?page=logs" class="btn"><?= $esc($t('Reset')) ?></a>
    </div>
  </form>

  <div class="logs-table-wrap">
    <table class="logs-table">
      <thead>
        <tr>
          <th><?= $esc($t('Data / Ora')) ?></th>
          <th><?= $esc($t('Utente')) ?></th>
          <th><?= $esc($t('Azione')) ?></th>
          <th><?= $esc($t('Entità')) ?></th>
          <th><?= $esc($t('Descrizione')) ?></th>
        </tr>
      </thead>
      <tbody>
        <?php foreach ($logs as $row): ?>
          <tr>
            <td class="muted"><?= $esc((string)($row['created_at'] ?? '')) ?></td>
            <td><strong><?= $esc((string)($row['username'] ?? 'sistema')) ?></strong></td>
            <td>
              <?php
                $actionValue = (string)($row['action'] ?? '');
                $actionLower = strtolower($actionValue);
                $actionBadgeClass = 'log-badge-info';
                if (str_contains($actionLower, 'host_down')
                    || str_contains($actionLower, 'service_closed')
                    || str_contains($actionLower, 'failed')
                    || str_contains($actionLower, 'error')
                    || str_contains($actionLower, 'delete')
                    || str_contains($actionLower, 'removed')
                ) {
                    $actionBadgeClass = 'log-badge-danger';
                } elseif (str_contains($actionLower, 'host_up')
                    || str_contains($actionLower, 'host_discovered')
                    || str_contains($actionLower, 'service_discovered')
                    || str_contains($actionLower, 'service_opened')
                    || str_contains($actionLower, 'create')
                    || str_contains($actionLower, 'recovered')
                    || str_contains($actionLower, 'success')
                    || str_contains($actionLower, 'enabled')
                    || str_contains($actionLower, 'activated')
                ) {
                    $actionBadgeClass = 'log-badge-success';
                } elseif (str_contains($actionLower, 'update')
                    || str_contains($actionLower, 'changed')
                    || str_contains($actionLower, 'ack')
                    || str_contains($actionLower, 'skipped')
                    || str_contains($actionLower, 'suppressed')
                    || str_contains($actionLower, 'maintenance')
                    || str_contains($actionLower, 'disabled')
                    || str_contains($actionLower, 'pause')
                ) {
                    $actionBadgeClass = 'log-badge-warning';
                } elseif (str_contains($actionLower, 'sync')
                    || str_contains($actionLower, 'scan')
                    || str_contains($actionLower, 'webhook')
                    || str_contains($actionLower, 'notification')
                ) {
                    $actionBadgeClass = 'log-badge-info';
                }
              ?>
              <span class="badge log-action-badge <?= $esc($actionBadgeClass) ?>"><?= $esc($actionValue) ?></span>
            </td>
            <td>
              <?php if (!empty($row['entity_type'])): ?>
                <code><?= $esc((string)$row['entity_type'] . (!empty($row['entity_id']) ? '#' . $row['entity_id'] : '')) ?></code>
              <?php else: ?>
                <span class="muted">-</span>
              <?php endif; ?>
            </td>
            <td class="log-description-cell">
              <div class="log-description-text"><?= $esc((string)($row['description'] ?? '')) ?></div>
              <?php if (!empty($row['metadata_json']) && is_array($row['metadata_json'])): ?>
                <div class="log-metadata"><code><?= $esc(json_encode($row['metadata_json'], JSON_UNESCAPED_UNICODE)) ?></code></div>
              <?php endif; ?>
            </td>
          </tr>
        <?php endforeach; ?>
        <?php if (!$logs): ?>
          <tr><td colspan="5" class="muted"><?= $esc($t('Nessun log trovato per i filtri selezionati.')) ?></td></tr>
        <?php endif; ?>
      </tbody>
    </table>
  </div>

  <div class="pagination">
    <span class="muted"><?= $esc($t('Pagina {page} di {pages} — {total} log', ['page' => $currentPage, 'pages' => $totalPages, 'total' => $total])) ?></span>
    <?php if ($currentPage > 1): ?>
      <a class="btn btn-sm" href="<?= $esc($buildUrl(['pg' => $currentPage - 1])) ?>"><?= $esc($t('‹ Prec')) ?></a>
    <?php endif; ?>
    <?php $startPage = max(1, $currentPage - 2); $endPage = min($totalPages, $currentPage + 2); ?>
    <?php for ($p = $startPage; $p <= $endPage; $p++): ?>
      <a class="btn btn-sm <?= $p === $currentPage ? 'btn-primary' : '' ?>"
         href="<?= $esc($buildUrl(['pg' => $p])) ?>"
         <?= $p === $currentPage ? 'aria-current="page"' : '' ?>><?= $p ?></a>
    <?php endfor; ?>
    <?php if ($currentPage < $totalPages): ?>
      <a class="btn btn-sm" href="<?= $esc($buildUrl(['pg' => $currentPage + 1])) ?>"><?= $esc($t('Succ ›')) ?></a>
    <?php endif; ?>
  </div>
</div>
