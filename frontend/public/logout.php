<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Auth/SessionAuth.php';

use Nidan\Auth\SessionAuth;

SessionAuth::clear();
header('Location: login.php');
exit;
