<?php
/**
 * Layout superiore condiviso della console PHP di Nidan-ng.
 *
 * Cosa fa questo codice:
 * - Costruisce il menu laterale filtrando `users_acl` in base ai permessi ACL dell'utente.
 * - Collega il foglio di stile `/assets/style.css` e renderizza header, utente/gruppi e flash message.
 */

declare(strict_types=1);

/** @var string $page */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$isAdmin = !empty($myAcl['is_admin']);
$canReadFeature = static function (string $feature) use ($perms, $isAdmin): bool {
    return $isAdmin
        || !empty($perms[$feature]['read'])
        || !empty($perms[$feature]['write']);
};

$navItems = [];
if ($canReadFeature('dashboard')) {
    $navItems['dashboard'] = 'Dashboard';
    $navItems['events'] = 'Eventi di Rete';
}
if ($canReadFeature('hosts')) {
    $navItems['hosts'] = 'Nodi di Rete';
}
if ($canReadFeature('network_map')) {
    $navItems['network_map'] = 'Network Map';
}
if ($canReadFeature('hosts')) {
    $navItems['services'] = 'Service Tag Cloud';
}
if ($canReadFeature('vulnerabilities')) {
    $navItems['vulnerabilities'] = 'Vulnerabilities';
}
if ($canReadFeature('networks')) {
    $navItems['networks'] = 'Reti monitorate';
}
if ($canReadFeature('schedules')) {
    $navItems['schedules'] = 'Pianificazioni';
}
if ($canReadFeature('agents')) {
    $navItems['agents'] = 'Agenti';
}
if ($canReadFeature('monitoring')) {
    $navItems['monitoring'] = 'Monitoring';
}
if ($canReadFeature('intel')) {
    $navItems['intel'] = 'CVE / CWE / KEV / Tech';
}
if ($canReadFeature('changes')) {
    $navItems['changes'] = 'Change Management';
}
if ($canReadFeature('maintenance')) {
    $navItems['maintenance'] = 'Finestre di Manutenzione';
}
if ($canReadFeature('reports')) {
    $navItems['reports'] = 'Report Esecutivi';
}
if ($canReadFeature('contacts_groups')) {
    $navItems['contacts_groups'] = 'Referenti';
}
if ($canReadFeature('webhooks')) {
    $navItems['webhooks'] = 'Webhook';
}
if ($canReadFeature('notifications')) {
    $navItems['notifications'] = 'Notifiche';
}
if ($canReadFeature('users')) {
    $navItems['users_acl'] = 'Utenti, Gruppi & ACL';
}
if ($isAdmin) {
    $navItems['backup'] = 'Import / Export';
}
if ($canReadFeature('logs')) {
    $navItems['logs'] = 'Logs';
}

$navIcons = [
    'dashboard'       => 'fa-gauge-high',
    'network_map'     => 'fa-diagram-project',
    'events'          => 'fa-bolt',
    'hosts'           => 'fa-server',
    'services'        => 'fa-tags',
    'vulnerabilities' => 'fa-shield-halved',
    'networks'        => 'fa-network-wired',
    'schedules'       => 'fa-calendar-days',
    'agents'          => 'fa-satellite-dish',
    'monitoring'      => 'fa-heart-pulse',
    'intel'           => 'fa-database',
    'changes'         => 'fa-code-branch',
    'maintenance'     => 'fa-wrench',
    'reports'         => 'fa-file-pdf',
    'contacts_groups' => 'fa-address-book',
    'webhooks'        => 'fa-plug',
    'notifications'   => 'fa-bell',
    'users_acl'       => 'fa-users-gear',
    'backup'          => 'fa-database',
    'logs'            => 'fa-file-lines',
    'about'           => 'fa-circle-info',
];

$navBottomItems = [
    'about' => 'Informazioni',
];

$pageTitles = $navItems + $navBottomItems;
$pageTitles['preferences'] = 'Preferenze Utente';
$pageTitles['host_detail'] = 'Dettaglio Nodo';
$pageTitles['unauthorized'] = 'Unauthorized';

$currentLocale = \Nidan\I18n\LangTools::locale();
$langEnParams = $_GET;
$langEnParams['lang'] = 'en';
$langItParams = $_GET;
$langItParams['lang'] = 'it';
?>
<!DOCTYPE html>
<html lang="<?= htmlspecialchars(\Nidan\I18n\LangTools::htmlLang(), ENT_QUOTES, 'UTF-8') ?>">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Nidan-ng — <?= htmlspecialchars($pageTitles[$page] ?? 'Console', ENT_QUOTES, 'UTF-8') ?></title>
  <link rel="stylesheet" href="/assets/fontawesome/css/all.min.css">
  <link rel="stylesheet" href="/assets/style.css">
</head>
<body>
  <aside class="sidebar">
    <div class="brand">
        <div class="brand-row">
            <img src="/assets/logo.svg" alt="Nidan-ng Logo" class="brand-logo">
            <div>
                <div class="brand-title">NIDAN-NG</div>
                <div class="brand-sub">Asset · Vuln · Change</div>
            </div>
        </div>
    </div>
    <?php foreach ($navItems as $slug => $label): ?>
      <a class="nav-link <?= ($page === $slug) ? 'active' : '' ?>"
         href="?page=<?= htmlspecialchars($slug, ENT_QUOTES, 'UTF-8') ?>">
        <i class="fa-solid <?= htmlspecialchars($navIcons[$slug] ?? 'fa-circle', ENT_QUOTES, 'UTF-8') ?>" aria-hidden="true"></i>
        <span><?= htmlspecialchars($label, ENT_QUOTES, 'UTF-8') ?></span>
      </a>
    <?php endforeach; ?>

    <div class="nav-bottom">
      <?php foreach ($navBottomItems as $slug => $label): ?>
        <a class="nav-link <?= ($page === $slug) ? 'active' : '' ?>"
           href="?page=<?= htmlspecialchars($slug, ENT_QUOTES, 'UTF-8') ?>">
          <i class="fa-solid <?= htmlspecialchars($navIcons[$slug] ?? 'fa-circle', ENT_QUOTES, 'UTF-8') ?>" aria-hidden="true"></i>
          <span><?= htmlspecialchars($label, ENT_QUOTES, 'UTF-8') ?></span>
        </a>
      <?php endforeach; ?>
    </div>
  </aside>

  <div class="main-wrap">
    <header class="topbar">
      <h1 class="topbar-title"><?= htmlspecialchars($pageTitles[$page] ?? 'Nidan-ng', ENT_QUOTES, 'UTF-8') ?></h1>
      <div class="topbar-right">
        <div class="lang-switch">
          <a class="lang-link <?= $currentLocale === 'en' ? 'active' : '' ?>" href="?<?= htmlspecialchars(http_build_query($langEnParams), ENT_QUOTES, 'UTF-8') ?>">EN</a>
          <a class="lang-link <?= $currentLocale === 'it' ? 'active' : '' ?>" href="?<?= htmlspecialchars(http_build_query($langItParams), ENT_QUOTES, 'UTF-8') ?>">IT</a>
        </div>
        <?php if (!empty($myAcl['username'])): ?>
          <a class="topbar-user" href="?page=preferences" title="Preferenze utente">
            <svg class="topbar-user-icon" viewBox="0 0 24 24" width="16" height="16" fill="none"
                 stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="12" cy="8" r="4"></circle>
              <path d="M4 21v-1a7 7 0 0 1 14 0v1"></path>
            </svg>
            <span><?= htmlspecialchars((string)$myAcl['username'], ENT_QUOTES, 'UTF-8') ?></span>
          </a>
          <?php if (!empty($myAcl['groups']) && is_array($myAcl['groups'])): ?>
            <?php
              $groupsText = implode(', ', array_map('strval', $myAcl['groups']));
              $groupsLabel = \Nidan\I18n\LangTools::t('Gruppi:');
            ?>
            <span class="muted topbar-groups" title="<?= htmlspecialchars($groupsLabel . ' ' . $groupsText, ENT_QUOTES, 'UTF-8') ?>">
              <span><?= htmlspecialchars($groupsLabel, ENT_QUOTES, 'UTF-8') ?></span>
              <span class="topbar-groups-list"><?= htmlspecialchars($groupsText, ENT_QUOTES, 'UTF-8') ?></span>
            </span>
          <?php endif; ?>
          <a class="btn btn-sm" href="?logout=1">Esci</a>
        <?php endif; ?>
      </div>
    </header>

    <main class="content">
      <?php if (!empty($flashSuccess)): ?>
        <div class="alert alert-ok"><?= htmlspecialchars((string)$flashSuccess, ENT_QUOTES, 'UTF-8') ?></div>
      <?php endif; ?>
      <?php if (!empty($flashError)): ?>
        <div class="alert alert-err"><?= htmlspecialchars((string)$flashError, ENT_QUOTES, 'UTF-8') ?></div>
      <?php endif; ?>
