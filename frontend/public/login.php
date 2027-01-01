<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Config.php';
require_once __DIR__ . '/../src/Auth/SessionAuth.php';
require_once __DIR__ . '/../src/ApiClient/NidanApiClient.php';
require_once __DIR__ . '/../src/I18n/LangTools.php';

use Nidan\ApiClient\NidanApiClient;
use Nidan\Auth\SessionAuth;
use Nidan\Config;
use Nidan\I18n\LangTools;

SessionAuth::start();
LangTools::boot();
ob_start();
if (SessionAuth::isAuthenticated()) {
    header('Location: index.php');
    exit;
}

$error = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || $password === '') {
        $error = 'Inserisci username e password.';
    } else {
        $client = new NidanApiClient(Config::apiBaseUrl());
        $res = $client->login($username, $password);
        if ($res['ok'] && is_array($res['data']) && !empty($res['data']['access_token'])) {
            SessionAuth::setSession(
                (string)$res['data']['access_token'],
                $username,
                (string)($res['data']['role'] ?? 'viewer')
            );
            LangTools::setLocale((string)($res['data']['language'] ?? 'en'));
            $_SESSION['nidan_show_update_popup'] = 1;
            header('Location: index.php');
            exit;
        }
        $error = $res['error'] ?? 'Accesso negato.';
    }
}
?>
<!DOCTYPE html>
<html lang="<?= htmlspecialchars(LangTools::htmlLang(), ENT_QUOTES, 'UTF-8') ?>">
<head>
  <meta charset="UTF-8">
  <title>Login — <?= htmlspecialchars(Config::appName(), ENT_QUOTES, 'UTF-8') ?></title>
  <link rel="stylesheet" href="assets/style.css">
</head>
<body class="auth-page">
  <div class="auth-card">
    <div class="lang-switch auth-lang-switch">
      <a class="lang-link <?= LangTools::locale() === 'en' ? 'active' : '' ?>" href="?lang=en">EN</a>
      <a class="lang-link <?= LangTools::locale() === 'it' ? 'active' : '' ?>" href="?lang=it">IT</a>
    </div>
    <div class="auth-header">
        <img src="assets/logo.svg" alt="Logo Nidan-ng" class="brand-logo">
        <h1><?= htmlspecialchars(Config::appName(), ENT_QUOTES, 'UTF-8') ?></h1>
    </div>
    <?php if ($error): ?>
      <div class="alert alert-err"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>
    <form method="post">
      <label>Utente o Email
        <input type="text" name="username" required autofocus>
      </label>
      <label>Password
        <input type="password" name="password" required>
      </label>
      <button type="submit" class="btn btn-primary">Accedi</button>
    </form>
  </div>
</body>
</html>
<?php echo LangTools::translateHtml(ob_get_clean());
