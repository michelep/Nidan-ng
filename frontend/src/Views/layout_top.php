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

$navT = static fn(string $text): string => \Nidan\I18n\LangTools::t($text);
$navEsc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

$navItemDefs = [
    'dashboard' => ['label' => 'Dashboard', 'feature' => 'dashboard', 'icon' => 'fa-gauge-high'],
    'events' => ['label' => 'Eventi di Rete', 'feature' => 'dashboard', 'icon' => 'fa-bolt'],
    'monitoring' => ['label' => 'Monitoring', 'feature' => 'monitoring', 'icon' => 'fa-heart-pulse'],
    'hosts' => ['label' => 'Nodi di Rete', 'feature' => 'hosts', 'icon' => 'fa-server'],
    'network_map' => ['label' => 'Network Map', 'feature' => 'network_map', 'icon' => 'fa-diagram-project'],
    'services' => ['label' => 'Service Tag Cloud', 'feature' => 'hosts', 'icon' => 'fa-tags'],
    'contacts_groups' => ['label' => 'Referenti', 'feature' => 'contacts_groups', 'icon' => 'fa-address-book'],
    'vulnerabilities' => ['label' => 'Vulnerabilities', 'feature' => 'vulnerabilities', 'icon' => 'fa-shield-halved'],
    'intel' => ['label' => 'CVE / CWE / KEV / Tech', 'feature' => 'intel', 'icon' => 'fa-microchip'],
    'networks' => ['label' => 'Reti Monitorate', 'feature' => 'networks', 'icon' => 'fa-network-wired'],
    'schedules' => ['label' => 'Pianificazioni', 'feature' => 'schedules', 'icon' => 'fa-calendar-days'],
    'agents' => ['label' => 'Agenti', 'feature' => 'agents', 'icon' => 'fa-satellite-dish'],
    'changes' => ['label' => 'Change Management', 'feature' => 'changes', 'icon' => 'fa-code-branch'],
    'maintenance' => ['label' => 'Finestre di Manutenzione', 'feature' => 'maintenance', 'icon' => 'fa-wrench'],
    'reports' => ['label' => 'Report Esecutivi', 'feature' => 'reports', 'icon' => 'fa-file-pdf'],
    'webhooks' => ['label' => 'Webhook', 'feature' => 'webhooks', 'icon' => 'fa-plug'],
    'notifications' => ['label' => 'Notifiche', 'feature' => 'notifications', 'icon' => 'fa-bell'],
    'system_health' => ['label' => 'System Health', 'feature' => 'retention', 'features' => ['retention', 'updates'], 'icon' => 'fa-clock-rotate-left'],
    'logs' => ['label' => 'Logs', 'feature' => 'logs', 'icon' => 'fa-file-lines'],
    'users_acl' => ['label' => 'Utenti, Gruppi & ACL', 'feature' => 'users', 'icon' => 'fa-users-gear'],
    'backup' => ['label' => 'Import / Export', 'feature' => '__admin__', 'icon' => 'fa-box-archive'],
    'about' => ['label' => 'Informazioni', 'feature' => '__public__', 'icon' => 'fa-circle-info'],
];

$navGroupsDef = [
    'operations' => [
        'label' => 'Operazioni',
        'items' => ['dashboard', 'events', 'monitoring'],
    ],
    'inventory' => [
        'label' => 'Inventario & Mappa',
        'items' => ['hosts', 'network_map', 'services', 'contacts_groups'],
    ],
    'security' => [
        'label' => 'Sicurezza & Vulnerabilità',
        'items' => ['vulnerabilities', 'intel'],
    ],
    'changes_ops' => [
        'label' => 'Cambi & Operazioni',
        'items' => ['networks', 'schedules', 'agents', 'changes', 'maintenance'],
    ],
    'admin' => [
        'label' => 'Report & Amministrazione',
        'items' => ['reports', 'webhooks', 'notifications', 'system_health', 'logs', 'users_acl', 'backup'],
    ],
];

$canAccessNavItem = static function (array $definition) use ($canReadFeature, $isAdmin): bool {
    $feature = (string)($definition['feature'] ?? '');
    if ($feature === '__public__') {
        return true;
    }
    if ($feature === '__admin__') {
        return $isAdmin;
    }
    if ($canReadFeature($feature)) {
        return true;
    }
    foreach ((array)($definition['features'] ?? []) as $alternativeFeature) {
        if (is_string($alternativeFeature) && $alternativeFeature !== '' && $canReadFeature($alternativeFeature)) {
            return true;
        }
    }
    return false;
};

$navGroups = [];
$navItems = [];
$navIcons = [];
foreach ($navGroupsDef as $groupKey => $groupDefinition) {
    $groupItems = [];
    foreach ((array)($groupDefinition['items'] ?? []) as $slug) {
        $definition = $navItemDefs[$slug] ?? null;
        if (!is_array($definition) || !$canAccessNavItem($definition)) {
            continue;
        }
        $groupItems[$slug] = $definition['label'];
        $navItems[$slug] = $definition['label'];
        $navIcons[$slug] = $definition['icon'];
    }
    if ($groupItems !== []) {
        $navGroups[$groupKey] = [
            'label' => $groupDefinition['label'],
            'items' => $groupItems,
        ];
    }
}

$navBottomItems = [];
if ($canAccessNavItem($navItemDefs['about'])) {
    $navBottomItems['about'] = $navItemDefs['about']['label'];
    $navIcons['about'] = $navItemDefs['about']['icon'];
}

$pageTitles = $navItems + $navBottomItems;
$pageTitles['preferences'] = 'Preferenze Utente';
$pageTitles['host_detail'] = 'Dettaglio Nodo';
$pageTitles['unauthorized'] = 'Unauthorized';

$activeNavSlug = $page === 'host_detail' ? 'hosts' : $page;
$activeNavGroup = null;
foreach ($navGroups as $groupKey => $groupDefinition) {
    if (array_key_exists($activeNavSlug, $groupDefinition['items'])) {
        $activeNavGroup = $groupKey;
        break;
    }
}
$defaultOpenNavGroup = $activeNavGroup ?? array_key_first($navGroups);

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
  <aside class="sidebar" id="appSidebar"
         data-active-group="<?= $navEsc((string)($activeNavGroup ?? '')) ?>"
         data-label-rail-collapse="<?= $navEsc($navT('Comprimi menu')) ?>"
         data-label-rail-expand="<?= $navEsc($navT('Espandi menu')) ?>"
         data-label-filter-empty="<?= $navEsc($navT('Nessuna voce corrisponde al filtro.')) ?>">
    <div class="brand">
        <div class="brand-row">
            <img src="/assets/logo.svg" alt="Nidan-ng Logo" class="brand-logo">
            <div class="brand-text">
                <div class="brand-title">NIDAN-NG</div>
                <div class="brand-sub">Asset · Vuln · Change</div>
            </div>
        </div>
        <button type="button" class="sidebar-rail-toggle" id="sidebarRailToggle"
                aria-expanded="true"
                aria-label="<?= $navEsc($navT('Comprimi menu')) ?>"
                title="<?= $navEsc($navT('Comprimi menu')) ?>">
            <i class="fa-solid fa-angles-left" aria-hidden="true"></i>
        </button>
    </div>

    <div class="sidebar-filter">
        <i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i>
        <input type="search" id="sidebarFilter"
               placeholder="<?= $navEsc($navT('Filtra menu...')) ?>"
               aria-label="<?= $navEsc($navT('Filtra menu (/)')) ?>"
               title="<?= $navEsc($navT('Filtra menu (/)')) ?>"
               autocomplete="off">
    </div>

    <nav class="nav-groups" id="sidebarNav" aria-label="<?= $navEsc($navT('Navigazione principale')) ?>">
      <?php foreach ($navGroups as $groupKey => $groupDefinition): ?>
        <?php
          $isActiveGroup = ($activeNavGroup === $groupKey);
          $isGroupOpen = $isActiveGroup || ($activeNavGroup === null && $groupKey === $defaultOpenNavGroup);
        ?>
        <details class="nav-group" data-nav-group="<?= $navEsc((string)$groupKey) ?>" <?= $isGroupOpen ? 'open' : '' ?>>
          <summary class="nav-group-summary" aria-expanded="<?= $isGroupOpen ? 'true' : 'false' ?>"
                   title="<?= $navEsc($navT('Mostra o nascondi sezione')) ?>">
            <span class="nav-group-label"><?= $navEsc($navT((string)$groupDefinition['label'])) ?></span>
            <i class="fa-solid fa-chevron-down nav-group-chevron" aria-hidden="true"></i>
          </summary>
          <div class="nav-group-items">
            <?php foreach ($groupDefinition['items'] as $slug => $label): ?>
              <?php $isActiveItem = ($activeNavSlug === $slug); ?>
              <a class="nav-link <?= $isActiveItem ? 'active' : '' ?>"
                 href="?page=<?= $navEsc((string)$slug) ?>"
                 title="<?= $navEsc($navT((string)$label)) ?>"
                 <?= $isActiveItem ? 'aria-current="page"' : '' ?>>
                <i class="fa-solid <?= $navEsc((string)($navIcons[$slug] ?? 'fa-circle')) ?>" aria-hidden="true"></i>
                <span><?= $navEsc($navT((string)$label)) ?></span>
              </a>
            <?php endforeach; ?>
          </div>
        </details>
      <?php endforeach; ?>
      <p class="nav-filter-empty muted" id="sidebarFilterEmpty" hidden><?= $navEsc($navT('Nessuna voce corrisponde al filtro.')) ?></p>
    </nav>

    <div class="nav-bottom">
      <?php foreach ($navBottomItems as $slug => $label): ?>
        <?php $isActiveBottom = ($page === $slug); ?>
        <a class="nav-link <?= $isActiveBottom ? 'active' : '' ?>"
           href="?page=<?= $navEsc((string)$slug) ?>"
           title="<?= $navEsc($navT((string)$label)) ?>"
           <?= $isActiveBottom ? 'aria-current="page"' : '' ?>>
          <i class="fa-solid <?= $navEsc((string)($navIcons[$slug] ?? 'fa-circle')) ?>" aria-hidden="true"></i>
          <span><?= $navEsc($navT((string)$label)) ?></span>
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
