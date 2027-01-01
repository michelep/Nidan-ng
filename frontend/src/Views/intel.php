<?php
// src/Views/intel.php
declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteIntel = !empty($perms['intel']['write']) || !empty($myAcl['is_admin']);
$activeModal = null;
$t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

$severityOptions = ['none', 'low', 'medium', 'high', 'critical'];
$severityLabels = [
    'none' => $t('Nessuna'),
    'low' => $t('Bassa'),
    'medium' => $t('Media'),
    'high' => $t('Alta'),
    'critical' => $t('Critica'),
];
$severityClasses = [
    'critical' => 'severity-critical',
    'high' => 'severity-high',
    'medium' => 'severity-medium',
    'low' => 'severity-low',
    'none' => 'severity-none',
];
$categoryLabels = [
    'os' => 'OS',
    'web_server' => $t('Web Server'),
    'database' => $t('Database'),
    'runtime' => $t('Runtime'),
    'network_service' => $t('Servizio di rete'),
    'other' => $t('Altro'),
];
$sortOptions = [
    'modified_at' => $t('Data aggiornamento'),
    'published_at' => $t('Data pubblicazione'),
    'cvss_v3' => 'CVSS v3',
    'severity' => $t('Severità'),
];
$currentSort = strtolower(trim((string)($_GET['sort'] ?? 'modified_at')));
if (!isset($sortOptions[$currentSort])) {
    $currentSort = 'modified_at';
}
$currentDir = strtolower(trim((string)($_GET['dir'] ?? 'desc'))) === 'asc' ? 'asc' : 'desc';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');

    if (!$canWriteIntel) {
        $flashError = $t('Non hai i permessi di scrittura su CVE/CWE/Tech.');
    } elseif ($action === 'toggle_tech_track') {
        $techId = (int)($_POST['tech_id'] ?? 0);
        $isTracked = ((string)($_POST['is_tracked'] ?? '0')) === '1';
        if ($techId <= 0) {
            $flashError = $t('ID tecnologia non valido.');
        } else {
            $res = $api->request('PATCH', "intel/technologies/{$techId}", ['is_tracked' => $isTracked]);
            if (!empty($res['ok'])) {
                $flashSuccess = $t('Tracking tecnologia aggiornato.');
            } else {
                $flashError = $t('Errore aggiornamento tracking: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($action === 'create_technology') {
        $name = trim((string)($_POST['name'] ?? ''));
        $vendor = trim((string)($_POST['vendor'] ?? ''));
        $category = (string)($_POST['category'] ?? 'other');
        $cpePrefix = trim((string)($_POST['cpe_prefix'] ?? ''));
        $isTracked = isset($_POST['is_tracked']);
        if ($name === '') {
            $flashError = $t('Il nome della tecnologia è obbligatorio.');
            $activeModal = 'modal-new-tech';
        } elseif (!array_key_exists($category, $categoryLabels)) {
            $flashError = $t('Categoria tecnologia non valida.');
            $activeModal = 'modal-new-tech';
        } else {
            $res = $api->request('POST', 'intel/technologies', [
                'name' => $name,
                'vendor' => $vendor !== '' ? $vendor : null,
                'category' => $category,
                'cpe_prefix' => $cpePrefix !== '' ? $cpePrefix : null,
                'is_tracked' => $isTracked,
            ]);
            if (!empty($res['ok'])) {
                $flashSuccess = $t("Tecnologia '{name}' aggiunta al catalogo.", ['name' => $name]);
            } else {
                $flashError = $t('Errore creazione tecnologia: {error}', [
                    'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                ]);
                $activeModal = 'modal-new-tech';
            }
        }
    } elseif ($action === 'sync_intel') {
        $res = $api->request('POST', 'intel/sync');
        if (!empty($res['ok']) && is_array($res['data'])) {
            $processed = (int)($res['data']['cves_processed'] ?? 0);
            $kevProcessed = (int)($res['data']['kev_processed'] ?? 0);
            $flashSuccess = $t('Sincronizzazione feed completata: {cves} CVE, {kev} KEV.', [
                'cves' => $processed,
                'kev' => $kevProcessed,
            ]);
        } else {
            $flashError = $t('Errore sincronizzazione feed: {error}', [
                'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
            ]);
        }
    }
}

$filterQ = trim((string)($_GET['q'] ?? ''));
$filterSeverity = strtolower(trim((string)($_GET['severity'] ?? '')));
if (!in_array($filterSeverity, $severityOptions, true)) {
    $filterSeverity = '';
}
$filterKevOnly = (string)($_GET['kev_only'] ?? '') === '1';
$filterTechRaw = trim((string)($_GET['cve_tech'] ?? ''));
$filterTechId = $filterTechRaw !== '' && ctype_digit($filterTechRaw) && (int)$filterTechRaw > 0 ? (int)$filterTechRaw : null;
$filterTechKey = $filterTechRaw !== '' && $filterTechId === null ? strtolower($filterTechRaw) : null;
$filterCwe = trim((string)($_GET['cwe'] ?? ''));
$drillTechId = (int)($_GET['tech_id'] ?? 0);
$cvePerPage = 25;
$cvePage = max(1, (int)($_GET['cve_pg'] ?? 1));

$techRes = $api->request('GET', 'intel/technologies');
$techs = ($techRes['ok'] && is_array($techRes['data'])) ? $techRes['data'] : [];

$buildCveQuery = static function (int $page) use (
    $cvePerPage,
    $filterQ,
    $filterSeverity,
    $filterKevOnly,
    $filterTechId,
    $filterTechKey,
    $filterCwe,
    $currentSort,
    $currentDir
): array {
    $query = [
        'limit' => $cvePerPage,
        'offset' => max(0, ($page - 1) * $cvePerPage),
        'sort' => $currentSort,
        'dir' => $currentDir,
    ];
    if ($filterQ !== '') {
        $query['q'] = $filterQ;
    }
    if ($filterSeverity !== '') {
        $query['severity'] = $filterSeverity;
    }
    if ($filterKevOnly) {
        $query['kev_only'] = 'true';
    }
    if ($filterTechId !== null) {
        $query['technology_id'] = $filterTechId;
    } elseif ($filterTechKey !== null) {
        $query['tech_key'] = $filterTechKey;
    }
    if ($filterCwe !== '') {
        $query['cwe'] = $filterCwe;
    }
    return $query;
};

$fetchCvePage = static function (int $page) use ($api, $buildCveQuery): array {
    $res = $api->request('GET', 'intel/cves/paged?' . http_build_query($buildCveQuery($page)));
    if (!empty($res['ok']) && is_array($res['data'])) {
        return [
            'items' => is_array($res['data']['items'] ?? null) ? $res['data']['items'] : [],
            'total' => (int)($res['data']['total'] ?? 0),
        ];
    }
    return ['items' => [], 'total' => 0];
};

$cveResult = $fetchCvePage($cvePage);
$cves = $cveResult['items'];
$cveTotal = $cveResult['total'];
$cveTotalPages = max(1, (int)ceil($cveTotal / $cvePerPage));
if ($cvePage > $cveTotalPages) {
    $cvePage = $cveTotalPages;
    $cveResult = $fetchCvePage($cvePage);
    $cves = $cveResult['items'];
    $cveTotal = $cveResult['total'];
    $cveTotalPages = max(1, (int)ceil($cveTotal / $cvePerPage));
}

$buildIntelUrl = static function (array $overrides = []) use (
    $filterQ,
    $filterSeverity,
    $filterKevOnly,
    $filterTechId,
    $filterTechKey,
    $filterCwe,
    $currentSort,
    $currentDir,
    $cvePage,
    $drillTechId
): string {
    $params = ['page' => 'intel'];
    if ($filterQ !== '') {
        $params['q'] = $filterQ;
    }
    if ($filterSeverity !== '') {
        $params['severity'] = $filterSeverity;
    }
    if ($filterKevOnly) {
        $params['kev_only'] = '1';
    }
    if ($filterTechId !== null) {
        $params['cve_tech'] = $filterTechId;
    } elseif ($filterTechKey !== null) {
        $params['cve_tech'] = $filterTechKey;
    }
    if ($filterCwe !== '') {
        $params['cwe'] = $filterCwe;
    }
    if ($currentSort !== 'modified_at') {
        $params['sort'] = $currentSort;
    }
    if ($currentDir !== 'desc') {
        $params['dir'] = $currentDir;
    }
    if ($cvePage > 1) {
        $params['cve_pg'] = $cvePage;
    }
    if ($drillTechId > 0) {
        $params['tech_id'] = $drillTechId;
    }
    $params = array_merge($params, $overrides);
    $params = array_filter($params, static fn($value): bool => $value !== null && $value !== '');
    return '?' . http_build_query($params);
};
$cveFeedUrl = static function (array $overrides = []) use ($buildIntelUrl): string {
    return $buildIntelUrl($overrides) . '#cve-feed';
};
$techDrillUrl = static function (int $techId) use ($buildIntelUrl, $cvePage): string {
    return $buildIntelUrl(['tech_id' => $techId, 'cve_pg' => $cvePage]) . '#technology-hosts';
};
$sortLink = static function (string $column) use ($currentSort, $currentDir, $cveFeedUrl): array {
    $nextDir = ($currentSort === $column && $currentDir === 'desc') ? 'asc' : 'desc';
    $active = $currentSort === $column;
    return [
        'url' => $cveFeedUrl(['sort' => $column, 'dir' => $nextDir, 'cve_pg' => 1]),
        'class' => 'sortable' . ($active ? ' sorted-' . $currentDir : ''),
        'indicator' => $active ? ($currentDir === 'asc' ? '▲' : '▼') : '↕',
    ];
};

$techDrill = null;
if ($drillTechId > 0) {
    $drillRes = $api->request('GET', "intel/technologies/{$drillTechId}/hosts");
    if (!empty($drillRes['ok']) && is_array($drillRes['data'])) {
        $techDrill = $drillRes['data'];
    }
}

$formatDate = static function ($raw): string {
    $value = str_replace('T', ' ', trim((string)($raw ?? '')));
    if ($value === '') {
        return '—';
    }
    return substr($value, 0, 19);
};
$shortText = static function (string $text, int $limit = 180): string {
    $clean = trim(preg_replace('/\s+/', ' ', $text) ?? $text);
    if (function_exists('mb_strimwidth')) {
        return mb_strimwidth($clean, 0, $limit, '…', 'UTF-8');
    }
    if (strlen($clean) <= $limit) {
        return $clean;
    }
    return substr($clean, 0, $limit) . '…';
};
$hasFilters = $filterQ !== '' || $filterSeverity !== '' || $filterKevOnly || $filterTechId !== null || $filterTechKey !== null || $filterCwe !== '';
$trackedTechCount = count(array_filter($techs, static fn(array $tech): bool => !empty($tech['is_tracked'])));
?>
<div id="intelPage" data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>"
     data-label-no-details="<?= $esc($t('Nessun dettaglio aggiuntivo disponibile.')) ?>">

  <div id="cve-feed" class="card">
    <div class="section-header-between">
      <div>
        <h2 style="margin:0;"><?= $esc($t('Feed CVE & CWE')) ?></h2>
        <p class="muted" style="margin:4px 0 0;">
          <?= $esc($t('{total} CVE corrispondenti ai filtri correnti', ['total' => $cveTotal])) ?>
        </p>
      </div>
      <?php if ($canWriteIntel): ?>
        <form method="post" class="inline-form">
          <input type="hidden" name="action" value="sync_intel">
          <button type="submit" class="btn btn-sm">
            <i class="fa-solid fa-rotate" aria-hidden="true"></i> <?= $esc($t('Sincronizza Feed')) ?>
          </button>
        </form>
      <?php endif; ?>
    </div>

    <form method="get" class="intel-filter-bar">
      <input type="hidden" name="page" value="intel">
      <?php if ($filterCwe !== ''): ?>
        <input type="hidden" name="cwe" value="<?= $esc($filterCwe) ?>">
      <?php endif; ?>
      <label><?= $esc($t('Cerca CVE / CWE / descrizione')) ?>
        <input type="search" name="q" value="<?= $esc($filterQ) ?>" placeholder="<?= $esc($t('es. CVE-2026, CWE-416, chrome')) ?>">
      </label>
      <label><?= $esc($t('Severità')) ?>
        <select name="severity">
          <option value=""><?= $esc($t('Tutte')) ?></option>
          <?php foreach ($severityOptions as $sev): ?>
            <option value="<?= $esc($sev) ?>" <?= $filterSeverity === $sev ? 'selected' : '' ?>>
              <?= $esc($severityLabels[$sev] ?? $sev) ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label><?= $esc($t('Tecnologia')) ?>
        <select name="cve_tech">
          <option value=""><?= $esc($t('Tutte le tecnologie')) ?></option>
          <?php foreach ($techs as $tech): ?>
            <?php
              $tid = (int)($tech['id'] ?? 0);
              $techKey = trim((string)($tech['tech_key'] ?? ''));
              if ($techKey === '') {
                  $techKey = strtolower(trim((string)($tech['name'] ?? '')));
              }
              $techValue = $techKey !== '' ? $techKey : (string)$tid;
              $techLabel = $techKey !== '' ? $techKey : (string)($tech['name'] ?? '');
              if (!empty($tech['vendor'])) {
                  $techLabel .= ' (' . (string)$tech['vendor'] . ')';
              }
              $techSelected = $filterTechRaw !== '' && (
                  $filterTechRaw === $techValue
                  || ($filterTechId !== null && $filterTechId === $tid)
              );
            ?>
            <option value="<?= $esc($techValue) ?>" <?= $techSelected ? 'selected' : '' ?>>
              <?= $esc($techLabel) ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label><?= $esc($t('Ordina per')) ?>
        <select name="sort">
          <?php foreach ($sortOptions as $sortKey => $sortLabel): ?>
            <option value="<?= $esc($sortKey) ?>" <?= $currentSort === $sortKey ? 'selected' : '' ?>>
              <?= $esc($sortLabel) ?>
            </option>
          <?php endforeach; ?>
        </select>
      </label>
      <label><?= $esc($t('Direzione')) ?>
        <select name="dir">
          <option value="desc" <?= $currentDir === 'desc' ? 'selected' : '' ?>><?= $esc($t('Decrescente')) ?></option>
          <option value="asc" <?= $currentDir === 'asc' ? 'selected' : '' ?>><?= $esc($t('Crescente')) ?></option>
        </select>
      </label>
      <label class="checkbox-inline intel-filter-check">
        <input type="checkbox" name="kev_only" value="1" class="checkbox-auto" <?= $filterKevOnly ? 'checked' : '' ?>>
        <span><?= $esc($t('Solo KEV')) ?></span>
      </label>
      <div class="intel-filter-actions">
        <button type="submit" class="btn btn-primary btn-sm"><?= $esc($t('Filtra')) ?></button>
        <a class="btn btn-sm" href="?page=intel#cve-feed"><?= $esc($t('Reset')) ?></a>
      </div>
    </form>
    <?php if ($filterCwe !== ''): ?>
      <div class="intel-active-filter">
        <span class="badge"><?= $esc($t('Filtro CWE')) ?>: <code><?= $esc($filterCwe) ?></code></span>
        <a class="btn btn-sm" href="<?= $esc($buildIntelUrl(['cwe' => null, 'cve_pg' => 1])) ?>#cve-feed">
          <?= $esc($t('Rimuovi filtro CWE')) ?>
        </a>
      </div>
    <?php endif; ?>

    <?php if (!$cves): ?>
      <div class="intel-empty-state">
        <h3><?= $esc($t('Nessun CVE trovato')) ?></h3>
        <p class="muted">
          <?= $esc($hasFilters
              ? $t('Nessun CVE corrisponde ai filtri selezionati. Prova a modificare i filtri o azzerarli.')
              : $t('Il feed CVE/CWE/KEV non contiene ancora record. Esegui una sincronizzazione o verifica la configurazione del feed.')) ?>
        </p>
        <div class="toolbar-row" style="margin-bottom:0;">
          <?php if ($hasFilters): ?>
            <a class="btn btn-primary" href="?page=intel#cve-feed"><?= $esc($t('Azzera filtri')) ?></a>
          <?php elseif ($canWriteIntel): ?>
            <form method="post" class="inline-form">
              <input type="hidden" name="action" value="sync_intel">
              <button type="submit" class="btn btn-primary"><?= $esc($t('Sincronizza Feed')) ?></button>
            </form>
          <?php endif; ?>
          <a class="btn" href="?page=hosts"><?= $esc($t('Apri Nodi di Rete')) ?></a>
        </div>
      </div>
    <?php else: ?>
      <div class="intel-table-wrap">
        <table class="intel-cve-table">
          <thead>
            <tr>
              <th><?= $esc($t('CVE ID')) ?></th>
              <?php $sevLink = $sortLink('severity'); ?>
              <th class="<?= $esc($sevLink['class']) ?>">
                <a href="<?= $esc($sevLink['url']) ?>"><?= $esc($t('Severità')) ?> <span class="sort-indicator"><?= $esc($sevLink['indicator']) ?></span></a>
              </th>
              <?php $cvssLink = $sortLink('cvss_v3'); ?>
              <th class="<?= $esc($cvssLink['class']) ?>">
                <a href="<?= $esc($cvssLink['url']) ?>">CVSS v3 <span class="sort-indicator"><?= $esc($cvssLink['indicator']) ?></span></a>
              </th>
              <th><?= $esc($t('CWE')) ?></th>
              <?php $pubLink = $sortLink('published_at'); ?>
              <th class="<?= $esc($pubLink['class']) ?>">
                <a href="<?= $esc($pubLink['url']) ?>"><?= $esc($t('Pubblicato')) ?> <span class="sort-indicator"><?= $esc($pubLink['indicator']) ?></span></a>
              </th>
              <th><?= $esc($t('Fonte')) ?></th>
              <th><?= $esc($t('Descrizione e dettagli')) ?></th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($cves as $cve): ?>
              <?php
                $cveId = (string)($cve['cve_id'] ?? '');
                $cveSeverity = strtolower((string)($cve['severity'] ?? 'none'));
                $severityClass = $severityClasses[$cveSeverity] ?? 'severity-none';
                $isKev = !empty($cve['is_kev']);
                $cweList = is_array($cve['cwes'] ?? null) ? $cve['cwes'] : [];
                $affectedTechs = is_array($cve['affected_technologies'] ?? null) ? $cve['affected_technologies'] : [];
                $kevData = is_array($cve['kev'] ?? null) ? $cve['kev'] : [];
                $summary = (string)($cve['summary'] ?? '');
              ?>
              <tr>
                <td class="cve-id-cell">
                  <a href="https://nvd.nist.gov/vuln/detail/<?= urlencode($cveId) ?>"
                     target="_blank" rel="noopener noreferrer"
                     title="<?= $esc($t('Apri dettaglio CVE su NVD')) ?>">
                    <code><?= $esc($cveId) ?></code>
                  </a>
                  <?php if ($isKev): ?>
                    <span class="badge badge-kev" title="<?= $esc($t('Incluso nel catalogo CISA KEV')) ?>">KEV</span>
                  <?php endif; ?>
                </td>
                <td>
                  <span class="badge <?= $esc($severityClass) ?>">
                    <?= $esc($severityLabels[$cveSeverity] ?? $cveSeverity) ?>
                  </span>
                </td>
                <td>
                  <?php if ($cve['cvss_v3_score'] !== null): ?>
                    <strong class="cvss-score"><?= $esc(number_format((float)$cve['cvss_v3_score'], 1)) ?></strong>
                  <?php else: ?>
                    <span class="muted">N/A</span>
                  <?php endif; ?>
                </td>
                <td class="cwe-cell">
                  <?php if ($cweList): ?>
                    <div class="intel-badge-list">
                      <?php foreach ($cweList as $cwe): ?>
                        <?php
                          $cweId = (string)($cwe['cwe_id'] ?? '');
                          if ($cweId === '') {
                              continue;
                          }
                        ?>
                        <a class="badge cwe-badge"
                           href="<?= $esc($cveFeedUrl(['cwe' => $cweId, 'cve_pg' => 1])) ?>"
                           title="<?= $esc((string)($cwe['name'] ?? $cweId)) ?>">
                          <?= $esc($cweId) ?>
                        </a>
                      <?php endforeach; ?>
                    </div>
                  <?php else: ?>
                    <span class="muted">N/A</span>
                  <?php endif; ?>
                </td>
                <td class="muted"><?= $esc($formatDate($cve['published_at'] ?? null)) ?></td>
                <td>
                  <span class="badge"><?= $esc((string)($cve['source_feed'] ?? '—')) ?></span>
                </td>
                <td class="intel-description-cell">
                  <div class="intel-summary-preview"><?= $esc($shortText($summary)) ?></div>
                  <details class="intel-cve-details">
                    <summary><?= $esc($t('Dettagli CVE')) ?></summary>
                    <div class="intel-cve-detail-body">
                      <p><?= $esc($summary) ?></p>
                      <dl class="intel-detail-list">
                        <dt><?= $esc($t('Pubblicato')) ?></dt>
                        <dd><?= $esc($formatDate($cve['published_at'] ?? null)) ?></dd>
                        <dt><?= $esc($t('Aggiornato')) ?></dt>
                        <dd><?= $esc($formatDate($cve['modified_at'] ?? null)) ?></dd>
                        <dt><?= $esc($t('Fonte')) ?></dt>
                        <dd><?= $esc((string)($cve['source_feed'] ?? '—')) ?></dd>
                        <?php if ($isKev): ?>
                          <dt>KEV</dt>
                          <dd>
                            <?= $esc($t('CISA KEV')) ?>
                            <?php if (!empty($kevData['due_date'])): ?> · <?= $esc($t('Scadenza')) ?>: <?= $esc((string)$kevData['due_date']) ?><?php endif; ?>
                            <?php if (!empty($kevData['known_ransomware_campaign_use'])): ?> · Ransomware: <?= $esc((string)$kevData['known_ransomware_campaign_use']) ?><?php endif; ?>
                            <?php if (!empty($kevData['required_action'])): ?><br><?= $esc((string)$kevData['required_action']) ?><?php endif; ?>
                          </dd>
                        <?php endif; ?>
                        <?php if ($cweList): ?>
                          <dt>CWE</dt>
                          <dd>
                            <?php foreach ($cweList as $cwe): ?>
                              <div><?= $esc((string)($cwe['cwe_id'] ?? '') . ' — ' . (string)($cwe['name'] ?? '')) ?></div>
                            <?php endforeach; ?>
                          </dd>
                        <?php endif; ?>
                        <?php if ($affectedTechs): ?>
                          <dt><?= $esc($t('Tecnologie interessate')) ?></dt>
                          <dd>
                            <?php foreach ($affectedTechs as $affected): ?>
                              <div>
                                <?= $esc((string)($affected['name'] ?? '') . (!empty($affected['vendor']) ? ' (' . $affected['vendor'] . ')' : '')) ?>
                              </div>
                            <?php endforeach; ?>
                          </dd>
                        <?php endif; ?>
                      </dl>
                    </div>
                  </details>
                </td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>

      <div class="pagination">
        <span class="muted">
          <?= $esc($t('Pagina {page} di {pages} — {total} CVE', [
              'page' => $cvePage,
              'pages' => $cveTotalPages,
              'total' => $cveTotal,
          ])) ?>
        </span>
        <?php if ($cvePage > 1): ?>
          <a class="btn btn-sm" href="<?= $esc($cveFeedUrl(['cve_pg' => $cvePage - 1])) ?>"><?= $esc($t('‹ Prec')) ?></a>
        <?php endif; ?>
        <?php $startPage = max(1, $cvePage - 2); $endPage = min($cveTotalPages, $cvePage + 2); ?>
        <?php for ($p = $startPage; $p <= $endPage; $p++): ?>
          <a class="btn btn-sm <?= $p === $cvePage ? 'btn-primary' : '' ?>"
             href="<?= $esc($cveFeedUrl(['cve_pg' => $p])) ?>"
             <?= $p === $cvePage ? 'aria-current="page"' : '' ?>><?= $p ?></a>
        <?php endfor; ?>
        <?php if ($cvePage < $cveTotalPages): ?>
          <a class="btn btn-sm" href="<?= $esc($cveFeedUrl(['cve_pg' => $cvePage + 1])) ?>"><?= $esc($t('Succ ›')) ?></a>
        <?php endif; ?>
      </div>
    <?php endif; ?>
  </div>

  <div id="technology-hosts" class="card">
    <div class="section-header-between">
      <div>
        <h2 style="margin:0;"><?= $esc($t('Tecnologie sui Nodi (Tracking Feed CVE/CWE)')) ?></h2>
        <p class="muted" style="margin:4px 0 0;">
          <?= $esc($t('Tecnologie tracciate: {tracked} su {total}', ['tracked' => $trackedTechCount, 'total' => count($techs)])) ?>
        </p>
      </div>
      <?php if ($canWriteIntel): ?>
        <div class="toolbar-row" style="margin-bottom:0;">
          <button type="button" class="btn btn-primary btn-sm" data-open-modal="modal-new-tech">
            <i class="fa-solid fa-plus" aria-hidden="true"></i> <?= $esc($t('Nuova Tecnologia')) ?>
          </button>
        </div>
      <?php endif; ?>
    </div>

    <?php if ($techDrill !== null): ?>
      <?php
        $drillTech = is_array($techDrill['technology'] ?? null) ? $techDrill['technology'] : [];
        $drillHosts = is_array($techDrill['hosts'] ?? null) ? $techDrill['hosts'] : [];
      ?>
      <div class="intel-drilldown">
        <div class="section-header-between">
          <h3 style="margin:0;">
            <?= $esc($t('Nodi associati a {name}', ['name' => (string)($drillTech['name'] ?? ('#' . $drillTechId))])) ?>
          </h3>
          <a class="btn btn-sm" href="<?= $esc($buildIntelUrl(['tech_id' => null])) ?>#technology-hosts"><?= $esc($t('Chiudi')) ?></a>
        </div>
        <?php if (!$drillHosts): ?>
          <p class="muted"><?= $esc($t('Nessun nodo associato a questa tecnologia. Il mapping CVE può esistere anche senza host_technologies rilevate.')) ?></p>
        <?php else: ?>
          <div class="intel-table-wrap">
            <table class="intel-tech-table">
              <thead>
                <tr>
                  <th><?= $esc($t('Nodo')) ?></th>
                  <th><?= $esc($t('Stato')) ?></th>
                  <th><?= $esc($t('Criticità')) ?></th>
                  <th><?= $esc($t('Versioni rilevate')) ?></th>
                  <th><?= $esc($t('Porte')) ?></th>
                  <th><?= $esc($t('Sorgente')) ?></th>
                  <th><?= $esc($t('Ultimo avvistamento')) ?></th>
                </tr>
              </thead>
              <tbody>
                <?php foreach ($drillHosts as $dh): ?>
                  <?php $dhId = (int)($dh['host_id'] ?? 0); ?>
                  <tr>
                    <td>
                      <a href="?page=host_detail&amp;id=<?= $dhId ?>">
                        <code><?= $esc((string)($dh['ip_address'] ?? '')) ?></code>
                      </a>
                      <?php if (!empty($dh['hostname'])): ?><div class="muted"><?= $esc((string)$dh['hostname']) ?></div><?php endif; ?>
                    </td>
                    <td><span class="badge <?= ($dh['status'] ?? '') === 'up' ? 'badge-up' : (($dh['status'] ?? '') === 'down' ? 'badge-down' : '') ?>"><?= $esc((string)($dh['status'] ?? 'unknown')) ?></span></td>
                    <td><span class="badge crit-<?= $esc((string)($dh['criticality'] ?? 'normal')) ?>"><?= $esc($t((string)($dh['criticality'] ?? 'normal'))) ?></span></td>
                    <td>
                      <?php $versions = is_array($dh['detected_versions'] ?? null) ? $dh['detected_versions'] : []; ?>
                      <?= $versions ? $esc(implode(', ', array_map('strval', $versions))) : '<span class="muted">N/A</span>' ?>
                    </td>
                    <td>
                      <?php $portsList = is_array($dh['ports'] ?? null) ? $dh['ports'] : []; ?>
                      <?= $portsList ? $esc(implode(', ', array_map('strval', $portsList))) : '<span class="muted">—</span>' ?>
                    </td>
                    <td class="muted"><?= $esc(implode(', ', array_map('strval', is_array($dh['sources'] ?? null) ? $dh['sources'] : []))) ?></td>
                    <td class="muted"><?= $esc($formatDate($dh['last_seen_at'] ?? null)) ?></td>
                  </tr>
                <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        <?php endif; ?>
      </div>
    <?php endif; ?>

    <?php if (!$techs): ?>
      <div class="intel-empty-state">
        <h3><?= $esc($t('Nessuna tecnologia presente nel catalogo')) ?></h3>
        <p class="muted">
          <?= $esc($t('Le tecnologie vengono popolate dal fingerprinting dei nodi e dalla sincronizzazione CVE/CWE. Aggiungi una tecnologia manualmente o verifica i nodi scansionati.')) ?>
        </p>
        <div class="toolbar-row" style="margin-bottom:0;">
          <?php if ($canWriteIntel): ?>
            <button type="button" class="btn btn-primary" data-open-modal="modal-new-tech"><?= $esc($t('Aggiungi Tecnologia')) ?></button>
            <form method="post" class="inline-form">
              <input type="hidden" name="action" value="sync_intel">
              <button type="submit" class="btn"><?= $esc($t('Sincronizza Feed')) ?></button>
            </form>
          <?php endif; ?>
          <a class="btn" href="?page=hosts"><?= $esc($t('Verifica Nodi di Rete')) ?></a>
        </div>
      </div>
    <?php else: ?>
      <?php if ($trackedTechCount === 0): ?>
        <div class="alert alert-warn">
          <?= $esc($t('Nessuna tecnologia è attualmente tracciata (is_tracked). Abilita almeno una tecnologia per il matching CVE sui nodi.')) ?>
        </div>
      <?php endif; ?>
      <div class="intel-table-wrap">
        <table class="intel-tech-table">
          <thead>
            <tr>
              <th><?= $esc($t('Tecnologia')) ?></th>
              <th><?= $esc($t('Categoria')) ?></th>
              <th><?= $esc($t('Nodi Associati')) ?></th>
              <th><?= $esc($t('CVE correlati')) ?></th>
              <th><?= $esc($t('Tracking')) ?></th>
              <?php if ($canWriteIntel): ?><th><?= $esc($t('Azione')) ?></th><?php endif; ?>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($techs as $tech): ?>
              <?php
                $tid = (int)($tech['id'] ?? 0);
                $hostsCount = (int)($tech['hosts_count'] ?? 0);
                $affectedCves = (int)($tech['affected_cves_count'] ?? 0);
                $kevCves = (int)($tech['kev_cves_count'] ?? 0);
                $isTracked = !empty($tech['is_tracked']);
              ?>
              <tr>
                <td>
                  <strong><?= $esc((string)($tech['name'] ?? '')) ?></strong>
                  <?php if (!empty($tech['vendor'])): ?><div class="muted"><?= $esc((string)$tech['vendor']) ?></div><?php endif; ?>
                </td>
                <td><?= $esc($categoryLabels[(string)($tech['category'] ?? 'other')] ?? (string)($tech['category'] ?? '')) ?></td>
                <td>
                  <?php if ($hostsCount > 0): ?>
                    <a class="intel-drill-link" href="<?= $esc($techDrillUrl($tid)) ?>">
                      <strong><?= $hostsCount ?></strong> <?= $esc($t('nodi')) ?>
                    </a>
                  <?php else: ?>
                    <span class="muted">N/A</span>
                    <div class="muted intel-hint-small">
                      <?= $esc($affectedCves > 0
                          ? $t('Nessun nodo associato (mapping CVE presente)')
                          : $t('Nessun nodo associato (verifica scansioni e tecnologie tracciate)')) ?>
                    </div>
                  <?php endif; ?>
                </td>
                <td>
                  <?php if ($affectedCves > 0): ?>
                    <a href="<?= $esc($cveFeedUrl(['cve_tech' => $tid, 'cve_pg' => 1])) ?>">
                      <strong><?= $affectedCves ?></strong> CVE
                    </a>
                    <?php if ($kevCves > 0): ?>
                      <span class="badge badge-kev">KEV: <?= $kevCves ?></span>
                    <?php endif; ?>
                  <?php else: ?>
                    <span class="muted">0</span>
                  <?php endif; ?>
                </td>
                <td>
                  <?= $isTracked
                      ? '<span class="badge badge-up">' . $esc($t('Attivo')) . '</span>'
                      : '<span class="badge">' . $esc($t('Ignorato')) . '</span>' ?>
                </td>
                <?php if ($canWriteIntel): ?>
                  <td>
                    <form method="post" class="inline-form">
                      <input type="hidden" name="action" value="toggle_tech_track">
                      <input type="hidden" name="tech_id" value="<?= $tid ?>">
                      <input type="hidden" name="is_tracked" value="<?= $isTracked ? '0' : '1' ?>">
                      <button type="submit" class="btn btn-sm">
                        <?= $esc($isTracked ? $t('Disabilita') : $t('Abilita')) ?>
                      </button>
                    </form>
                  </td>
                <?php endif; ?>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php endif; ?>
  </div>

  <?php if ($canWriteIntel): ?>
    <dialog id="modal-new-tech" class="modal" aria-labelledby="modal-new-tech-title">
      <div class="modal-header">
        <h3 id="modal-new-tech-title"><?= $esc($t('Nuova Tecnologia')) ?></h3>
        <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
      </div>
      <form method="post" class="modal-body">
        <input type="hidden" name="action" value="create_technology">
        <div class="grid-2">
          <label><?= $esc($t('Nome Tecnologia')) ?>
            <input type="text" name="name" required maxlength="120" placeholder="es. nginx">
          </label>
          <label><?= $esc($t('Vendor (opzionale)')) ?>
            <input type="text" name="vendor" maxlength="120" placeholder="es. f5">
          </label>
          <label><?= $esc($t('Categoria')) ?>
            <select name="category">
              <?php foreach ($categoryLabels as $catKey => $catLabel): ?>
                <option value="<?= $esc($catKey) ?>" <?= $catKey === 'other' ? 'selected' : '' ?>><?= $esc($catLabel) ?></option>
              <?php endforeach; ?>
            </select>
          </label>
          <label>CPE prefix (<?= $esc($t('opzionale')) ?>)
            <input type="text" name="cpe_prefix" maxlength="255" placeholder="cpe:2.3:a:vendor:product">
          </label>
        </div>
        <label class="checkbox-inline">
          <input type="checkbox" name="is_tracked" value="1" class="checkbox-auto" checked>
          <span><?= $esc($t('Traccia per matching CVE')) ?></span>
        </label>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
          <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Tecnologia')) ?></button>
        </div>
      </form>
    </dialog>
  <?php endif; ?>
</div>
<script src="/js/modals.js" defer></script>
