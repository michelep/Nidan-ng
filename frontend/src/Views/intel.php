<?php
// src/Views/intel.php
declare(strict_types=1);

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canWriteIntel = !empty($perms['intel']['write']) || !empty($myAcl['is_admin']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');

    if (!$canWriteIntel) {
        $flashError = 'Non hai i permessi di scrittura su CVE/CWE/Tech.';
    } elseif ($action === 'toggle_tech_track') {
        $techId = (int)($_POST['tech_id'] ?? 0);
        $isTracked = ((string)($_POST['is_tracked'] ?? '0')) === '1';
        if ($techId <= 0) {
            $flashError = 'ID tecnologia non valido.';
        } else {
            $res = $api->request('PATCH', "intel/technologies/{$techId}", ['is_tracked' => $isTracked]);
            if (!empty($res['ok'])) {
                $flashSuccess = 'Tracking tecnologia aggiornato.';
            } else {
                $flashError = 'Errore aggiornamento tracking: ' . (string)($res['error'] ?? 'errore sconosciuto');
            }
        }
    }
}

$techRes = $api->request('GET', 'intel/technologies');
$techs = ($techRes['ok'] && is_array($techRes['data'])) ? $techRes['data'] : [];

$cveRes = $api->request('GET', 'intel/cves');
$cves = ($cveRes['ok'] && is_array($cveRes['data'])) ? $cveRes['data'] : [];
?>
<div class="card">
  <h2>Tecnologie sui Nodi (Tracking Feed CVE/CWE)</h2>
  <table>
    <thead><tr><th>Tecnologia</th><th>Categoria</th><th>Nodi Associati</th><th>Tracking</th><th>Azione</th></tr></thead>
    <tbody>
      <?php foreach ($techs as $t): ?>
        <tr>
          <td><strong><?= htmlspecialchars((string)$t['name'], ENT_QUOTES, 'UTF-8') ?></strong></td>
          <td><?= htmlspecialchars((string)$t['category'], ENT_QUOTES, 'UTF-8') ?></td>
          <td><?= (int)($t['hosts_count'] ?? 0) ?></td>
          <td><?= !empty($t['is_tracked']) ? '<span class="badge badge-up">Attivo</span>' : '<span class="badge">Ignorato</span>' ?></td>
          <td>
            <?php if ($canWriteIntel): ?>
              <form method="post" style="display:inline;">
                <input type="hidden" name="action" value="toggle_tech_track">
                <input type="hidden" name="tech_id" value="<?= (int)$t['id'] ?>">
                <input type="hidden" name="is_tracked" value="<?= empty($t['is_tracked']) ? '1' : '0' ?>">
                <button type="submit" class="btn btn-sm"><?= empty($t['is_tracked']) ? 'Abilita' : 'Disabilita' ?></button>
              </form>
            <?php else: ?>
              <span class="muted">—</span>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

<div class="card">
  <h2>Feed CVE & CWE</h2>
  <table>
    <thead><tr><th>CVE ID</th><th>Severità</th><th>CVSS v3</th><th>CWE</th><th>Descrizione</th></tr></thead>
    <tbody>
      <?php foreach ($cves as $cve): ?>
        <tr>
          <td><code><?= htmlspecialchars((string)$cve['cve_id'], ENT_QUOTES, 'UTF-8') ?></code></td>
          <td><span class="badge"><?= htmlspecialchars((string)$cve['severity'], ENT_QUOTES, 'UTF-8') ?></span></td>
          <td><?= htmlspecialchars((string)($cve['cvss_v3_score'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></td>
          <td>
            <?php foreach ((array)($cve['cwes'] ?? []) as $w): ?>
              <span class="badge"><?= htmlspecialchars((string)$w, ENT_QUOTES, 'UTF-8') ?></span>
            <?php endforeach; ?>
          </td>
          <td><?= htmlspecialchars((string)$cve['summary'], ENT_QUOTES, 'UTF-8') ?></td>
        </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>
