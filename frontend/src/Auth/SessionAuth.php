<?php
declare(strict_types=1);

namespace Nidan\Auth;

final class SessionAuth
{
    public static function start(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            session_set_cookie_params([
                'lifetime' => 0,
                'path' => '/',
                'httponly' => true,
                'samesite' => 'Strict',
                'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
            ]);
            session_start();
        }
    }

    public static function setSession(string $token, string $username, string $role): void
    {
        self::start();
        session_regenerate_id(true);
        $_SESSION['nidan_jwt'] = $token;
        $_SESSION['nidan_user'] = $username;
        $_SESSION['nidan_role'] = $role;
    }

    public static function clear(): void
    {
        self::start();
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                time() - 42000,
                $params['path'],
                $params['domain'],
                $params['secure'],
                $params['httponly']
            );
        }
        session_destroy();
    }

    public static function token(): ?string
    {
        self::start();
        return isset($_SESSION['nidan_jwt']) && is_string($_SESSION['nidan_jwt'])
            ? $_SESSION['nidan_jwt']
            : null;
    }

    public static function username(): string
    {
        self::start();
        return (string)($_SESSION['nidan_user'] ?? '');
    }

    public static function role(): string
    {
        self::start();
        return (string)($_SESSION['nidan_role'] ?? 'viewer');
    }

    public static function isAuthenticated(): bool
    {
        return self::token() !== null && self::token() !== '';
    }

    public static function canWrite(): bool
    {
        return in_array(self::role(), ['admin', 'operator'], true);
    }

    public static function csrfToken(): string
    {
        self::start();
        if (empty($_SESSION['nidan_csrf']) || !is_string($_SESSION['nidan_csrf'])) {
            $_SESSION['nidan_csrf'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['nidan_csrf'];
    }

    public static function verifyCsrf(?string $token): bool
    {
        self::start();
        $expected = $_SESSION['nidan_csrf'] ?? '';
        return is_string($expected)
            && $expected !== ''
            && is_string($token)
            && $token !== ''
            && hash_equals($expected, $token);
    }
}
