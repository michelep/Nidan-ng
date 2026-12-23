<?php
/**
 * Vista "Vulnerabilities" di Nidan-ng.
 *
 * Elenca le vulnerabilità attive (stato aperto) rilevate sui nodi con IP e severità.
 * Il click sull'IP apre la scheda di dettaglio del nodo.
 */

declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */

$findingsRes = $api->request('GET', 'vulnerabilities/findings?status=open');
$findings = (!empty($findingsRes['ok']) && is_array($findingsRes['data'])) ? $findingsRes['data'] : [];
$hostFilter = (int)($_GET['host_id'] ?? 0);
$hostFilterLabel = '';
if ($hostFilter > 0) {
    $filteredFindings = [];
    foreach ($findings as $finding) {
        if ((int)($finding['host_id'] ?? 0) === $hostFilter) {
            $filteredFindings[] = $finding;
            if ($hostFilterLabel === '') {
                $hostFilterLabel = trim((string)($finding['ip_address'] ?? '') . ' ' . (string)($finding['hostname'] ?? ''));
            }
        }
    }
    $findings = $filteredFindings;
}

$severityClass = [
    'critical' => 'sev-critical',
    'high' => 'sev-high',
    'medium' => 'sev-medium',
    'low' => 'sev-low',
    'none' => 'sev-none',
];
?>
<div class="card">
  <h2>Vulnerabilities</h2>
  <p class="muted">
    Elenco delle vulnerabilità attive (stato aperto) rilevate sui nodi. Clicca sull'IP per aprire la scheda del nodo.
  </p>
  <?php if ($hostFilter > 0): ?>
    <div class="hdt-hint">
      <i class="fa-solid fa-filter" aria-hidden="true"></i>
      <span><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Filtro nodo'), ENT_QUOTES, 'UTF-8') ?> #<?= $hostFilter ?><?= $hostFilterLabel !== '' ? ' — ' . htmlspecialchars($hostFilterLabel, ENT_QUOTES, 'UTF-8') : '' ?></span>
      <a class="btn btn-sm" href="?page=vulnerabilities"><?= htmlspecialchars(\Nidan\I18n\LangTools::t('Reset filtro'), ENT_QUOTES, 'UTF-8') ?></a>
    </div>
  <?php endif; ?>
  <table>
    <thead>
      <tr>
        <th>IP</th>
        <th>Hostname</th>
        <th>CVE</th>
        <th>Severity</th>
        <th>Title</th>
        <th>Status</th>
        <th>Ultimo rilevamento</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($findings as $f): ?>
        <?php
          $hostId = (int)($f['host_id'] ?? 0);
          $severity = strtolower((string)($f['severity'] ?? 'none'));
          $lastSeenRaw = (string)($f['last_seen_at'] ?? '');
          $lastSeen = $lastSeenRaw !== '' ? str_replace('T', ' ', substr($lastSeenRaw, 0, 19)) : '-';
        ?>
        <tr>
          <td>
            <a href="?page=host_detail&amp;id=<?= $hostId ?>" title="Apri scheda nodo">
              <code><?= htmlspecialchars((string)($f['ip_address'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code>
            </a>
          </td>
          <td><?= htmlspecialchars((string)($f['hostname'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></td>
          <td><code><?= htmlspecialchars((string)($f['cve_id'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></code></td>
          <td>
            <span class="badge <?= htmlspecialchars($severityClass[$severity] ?? 'sev-none', ENT_QUOTES, 'UTF-8') ?>">
              <?= htmlspecialchars(ucfirst($severity), ENT_QUOTES, 'UTF-8') ?>
            </span>
          </td>
          <td><?= htmlspecialchars((string)($f['title'] ?? ''), ENT_QUOTES, 'UTF-8') ?></td>
          <td><?= htmlspecialchars((string)($f['status'] ?? ''), ENT_QUOTES, 'UTF-8') ?></td>
          <td class="muted"><?= htmlspecialchars($lastSeen, ENT_QUOTES, 'UTF-8') ?></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$findings): ?>
        <tr><td colspan="7" class="muted">Nessuna vulnerabilità attiva rilevata.</td></tr>
      <?php endif; ?>
    </tbody>
  </table>
</div>
