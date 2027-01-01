<?php
/**
 * Entry point front-controller della console web PHP di Nidan-ng.
 *
 * Cosa fa questo codice:
 * - Verifica la sessione autenticata (redirect a `login.php` se assente) e gestisce il logout.
 * - Recupera i permessi ACL dell'utente corrente (`/api/v1/acl/me`).
 * - Instrada le richieste (`?page=...`) verso le viste autorizzate e include layout top/bottom.
 */

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../src/I18n/LangTools.php';

use Nidan\ApiClient\NidanApiClient;
use Nidan\Auth\SessionAuth;
use Nidan\Config;
use Nidan\I18n\LangTools;

SessionAuth::start();
LangTools::boot();

if (isset($_GET['logout'])) {
    SessionAuth::clear();
    header('Location: login.php');
    exit;
}

if (!SessionAuth::isAuthenticated()) {
    header('Location: login.php');
    exit;
}

$api = new NidanApiClient(Config::apiBaseUrl(), SessionAuth::token());

$flashSuccess = null;
$flashError = null;

$aclMeRes = $api->request('GET', 'acl/me');
if (empty($aclMeRes['ok']) && (int)($aclMeRes['status'] ?? 0) === 401) {
    SessionAuth::clear();
    header('Location: login.php');
    exit;
}

$myAcl = (!empty($aclMeRes['ok']) && is_array($aclMeRes['data'])) ? $aclMeRes['data'] : [
    'username' => '',
    'is_admin' => false,
    'groups' => [],
    'features' => [],
    'permissions' => [],
];
$myAclPerms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$canReadUpdates = !empty($myAcl['is_admin'])
    || !empty($myAclPerms['updates']['read'])
    || !empty($myAclPerms['updates']['write']);

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_POST['update_action'] ?? '') === 'dismiss_update') {
    if (!$canReadUpdates) {
        $flashError = LangTools::t('Non hai i permessi per gestire gli aggiornamenti di sistema.');
    } elseif (!SessionAuth::verifyCsrf((string)($_POST['csrf_token'] ?? ''))) {
        $flashError = LangTools::t('CSRF token non valido. Ricarica la pagina e riprova.');
    } else {
        $dismissVersion = trim((string)($_POST['version'] ?? ''));
        $dismissRes = $api->request('POST', 'system/update/dismiss', ['version' => $dismissVersion]);
        if (!empty($dismissRes['ok'])) {
            $redirectParams = $_GET;
            unset($redirectParams['logout']);
            $location = $redirectParams ? ('?' . http_build_query($redirectParams)) : '?page=dashboard';
            header('Location: ' . $location);
            exit;
        }
        $flashError = LangTools::t('Errore archiviazione notifica aggiornamento: {error}', [
            'error' => (string)($dismissRes['error'] ?? LangTools::t('errore sconosciuto')),
        ]);
    }
}

$updatePopup = null;
if (!empty($_SESSION['nidan_show_update_popup'])) {
    unset($_SESSION['nidan_show_update_popup']);
    if ($canReadUpdates) {
        $updateStatusRes = $api->request('GET', 'system/update');
        if (!empty($updateStatusRes['ok']) && is_array($updateStatusRes['data'])) {
            $updateStatusData = $updateStatusRes['data'];
            if (!empty($updateStatusData['update_available']) && empty($updateStatusData['dismissed'])) {
                $updatePopup = $updateStatusData;
            }
        }
    }
}

$allowedPages = [
    'dashboard'       => __DIR__ . '/../src/Views/dashboard.php',
    'network_map'     => __DIR__ . '/../src/Views/network_map.php',
    'backup'          => __DIR__ . '/../src/Views/backup.php',
    'system_health'   => __DIR__ . '/../src/Views/system_health.php',
    'reports'         => __DIR__ . '/../src/Views/reports.php',
    'events'          => __DIR__ . '/../src/Views/events.php',
    'networks'        => __DIR__ . '/../src/Views/networks.php',
    'schedules'       => __DIR__ . '/../src/Views/schedules.php',
    'agents'          => __DIR__ . '/../src/Views/agents.php',
    'hosts'           => __DIR__ . '/../src/Views/hosts.php',
    'host_detail'     => __DIR__ . '/../src/Views/host_detail.php',
    'services'        => __DIR__ . '/../src/Views/services.php',
    'contacts_groups' => __DIR__ . '/../src/Views/contacts_groups.php',
    'vulnerabilities' => __DIR__ . '/../src/Views/vulnerabilities.php',
    'changes'         => __DIR__ . '/../src/Views/changes.php',
    'maintenance'     => __DIR__ . '/../src/Views/maintenance.php',
    'intel'           => __DIR__ . '/../src/Views/intel.php',
    'logs'            => __DIR__ . '/../src/Views/logs.php',
    'users_acl'       => __DIR__ . '/../src/Views/users_acl.php',
    'webhooks'        => __DIR__ . '/../src/Views/webhooks.php',
    'monitoring'      => __DIR__ . '/../src/Views/monitoring.php',
    'notifications'   => __DIR__ . '/../src/Views/notifications.php',
    'preferences'     => __DIR__ . '/../src/Views/preferences.php',
    'about'           => __DIR__ . '/../src/Views/about.php',
];

$requestedPage = (string)($_GET['page'] ?? 'dashboard');
$page = array_key_exists($requestedPage, $allowedPages) ? $requestedPage : 'dashboard';

$pageAclRequirements = [
    'dashboard'      => 'dashboard',
    'events'         => 'dashboard',
    'reports'        => 'reports',
    'network_map'    => 'network_map',
    'networks'       => 'networks',
    'schedules'      => 'schedules',
    'agents'         => 'agents',
    'hosts'          => 'hosts',
    'host_detail'    => 'hosts',
    'services'       => 'hosts',
    'contacts_groups'=> 'contacts_groups',
    'vulnerabilities'=> 'vulnerabilities',
    'changes'        => 'changes',
    'maintenance'    => 'maintenance',
    'intel'          => 'intel',
    'logs'           => 'logs',
    'users_acl'      => 'users',
    'webhooks'       => 'webhooks',
    'monitoring'     => 'monitoring',
    'notifications'  => 'notifications',
    'system_health'  => 'retention',
];

$unauthorizedPage = false;
if (isset($pageAclRequirements[$page])) {
    $perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
    $requiredFeature = $pageAclRequirements[$page];
    $canReadPage = !empty($perms[$requiredFeature]['read'])
        || !empty($perms[$requiredFeature]['write'])
        || !empty($myAcl['is_admin']);
    if ($page === 'system_health') {
        $canReadPage = $canReadPage
            || !empty($perms['updates']['read'])
            || !empty($perms['updates']['write']);
    }
    if (!$canReadPage) {
        $unauthorizedPage = true;
    }
}
if ($page === 'backup' && empty($myAcl['is_admin'])) {
    $unauthorizedPage = true;
}

if ($unauthorizedPage) {
    http_response_code(403);
    $page = 'unauthorized';
    $viewHtml = '<div class="card"><div class="alert alert-err" role="alert">Unauthorized</div></div>';
} else {
    $viewFile = $allowedPages[$page];
    // Esegue prima la logica della vista (che può impostare i flash message) e ne cattura l'HTML,
    // poi renderizza il layout in modo che i messaggi di esito siano visibili.
    ob_start();
    if (is_file($viewFile)) {
        require $viewFile;
    } else {
        echo '<div class="card"><p class="muted">Vista non ancora presente su disco: <code>'
            . htmlspecialchars(basename($viewFile), ENT_QUOTES, 'UTF-8')
            . '</code></p></div>';
    }
    $viewHtml = ob_get_clean();
}

ob_start();
require_once __DIR__ . '/../src/Views/layout_top.php';
echo $viewHtml;

$bottomFile = __DIR__ . '/../src/Views/layout_bottom.php';
if (is_file($bottomFile)) {
    require $bottomFile;
} else {
    echo '</main></div></body></html>';
}
echo LangTools::translateHtml(ob_get_clean());
