<?php
declare(strict_types=1);

namespace Nidan;

final class Config
{
    public const VERSION = '0.0.5';
    public const AUTHOR = 'Michele "o-zone@zerozone.it" Pinassi';
    public const WEBSITE = 'https://www.zerozone.it';
    public const LICENSE = 'GNU General Public License v3.0 (GPL-3.0)';

    public static function apiBaseUrl(): string
    {
        $env = getenv('NIDAN_API_BASE_URL') ?: getenv('NIDAN_API_BASE');
        return $env ? rtrim($env, '/') : 'http://127.0.0.1:8000/api/v1';
    }

    public static function appName(): string
    {
        return 'Nidan-ng';
    }

    public static function appVersion(): string
    {
        return self::VERSION;
    }

    public static function author(): string
    {
        return self::AUTHOR;
    }

    public static function website(): string
    {
        return self::WEBSITE;
    }

    public static function license(): string
    {
        return self::LICENSE;
    }
}
