<?php
declare(strict_types=1);

namespace Nidan\I18n;

final class LangTools
{
    public const SUPPORTED_LOCALES = ['en', 'it'];
    public const DEFAULT_LOCALE = 'en';

    private static string $locale = self::DEFAULT_LOCALE;
    private static array $messages = [];
    private static array $phrases = [];
    private static array $patterns = [];
    private static bool $booted = false;

    public static function boot(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
        }
        $requested = isset($_GET['lang']) ? strtolower(trim((string)$_GET['lang'])) : '';
        if ($requested !== '' && in_array($requested, self::SUPPORTED_LOCALES, true)) {
            $_SESSION['nidan_lang'] = $requested;
        }
        $stored = $_SESSION['nidan_lang'] ?? null;
        self::$locale = (is_string($stored) && in_array($stored, self::SUPPORTED_LOCALES, true))
            ? $stored
            : self::DEFAULT_LOCALE;
        self::$booted = true;
        self::loadTranslations();
    }

    public static function ensureBooted(): void
    {
        if (!self::$booted) {
            self::boot();
        }
    }

    public static function locale(): string
    {
        self::ensureBooted();
        return self::$locale;
    }

    public static function htmlLang(): string
    {
        $locale = self::locale();
        return $locale === 'it' ? 'it' : 'en';
    }

    public static function setLocale(string $locale): void
    {
        $locale = strtolower(trim($locale));
        if (!in_array($locale, self::SUPPORTED_LOCALES, true)) {
            return;
        }
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
        }
        $_SESSION['nidan_lang'] = $locale;
        self::$locale = $locale;
        self::$booted = true;
        self::loadTranslations();
    }

    private static function loadTranslations(): void
    {
        self::$messages = [];
        self::$phrases = [];
        self::$patterns = [];
        $file = dirname(__DIR__, 2) . '/lang/' . self::$locale . '.php';
        if (!is_file($file)) {
            return;
        }
        $data = require $file;
        if (!is_array($data)) {
            return;
        }
        self::$messages = is_array($data['messages'] ?? null) ? $data['messages'] : [];
        self::$phrases = is_array($data['phrases'] ?? null) ? $data['phrases'] : [];
        self::$patterns = is_array($data['patterns'] ?? null) ? $data['patterns'] : [];

        // Aggiunge automaticamente come frasi tutte le traduzioni multi-parola:
        // consente di tradurre anche messaggi dinamici che contengono etichette note.
        foreach (self::$messages as $source => $translated) {
            if (is_string($source) && is_string($translated) && !isset(self::$phrases[$source])) {
                if (str_contains($source, ' ') && mb_strlen($source) >= 4) {
                    self::$phrases[$source] = $translated;
                }
            }
        }
    }

    public static function t(string $text, array $params = []): string
    {
        self::ensureBooted();
        $translated = self::$messages[$text] ?? $text;
        foreach ($params as $key => $value) {
            $translated = str_replace('{' . $key . '}', (string)$value, $translated);
        }
        return $translated;
    }

    public static function translateHtml(string $html): string
    {
        if ($html === '') {
            return $html;
        }
        self::ensureBooted();
        if (self::$locale !== 'en') {
            return $html;
        }
        $parts = preg_split('/(<[^>]*>)/s', $html, -1, PREG_SPLIT_DELIM_CAPTURE);
        if ($parts === false) {
            return $html;
        }
        $skipTags = ['script' => true, 'style' => true, 'pre' => true, 'code' => true];
        $skipDepth = 0;
        $out = '';
        $phrases = self::$phrases;
        if ($phrases) {
            uksort($phrases, static function ($a, $b): int {
                return strlen((string)$b) <=> strlen((string)$a);
            });
        }
        foreach ($parts as $part) {
            if ($part === '') {
                continue;
            }
            if ($part[0] === '<') {
                $tagName = '';
                $isClosing = (strlen($part) > 1 && $part[1] === '/');
                if (preg_match('/^<\s*\/?\s*([a-zA-Z0-9]+)/', $part, $m)) {
                    $tagName = strtolower($m[1]);
                }
                if (!$isClosing && $tagName !== '' && isset($skipTags[$tagName])) {
                    $skipDepth++;
                } elseif ($isClosing && $tagName !== '' && isset($skipTags[$tagName]) && $skipDepth > 0) {
                    $skipDepth--;
                }
                if (
                    $skipDepth === 0
                    && $tagName !== ''
                    && !isset($skipTags[$tagName])
                    && !str_starts_with($part, '<!')
                    && $part[1] !== '/'
                ) {
                    $part = preg_replace_callback(
                        '/(\b(?:placeholder|title|aria-label|alt|data-confirm)\s*=\s*")([^"]*)(")/i',
                        static function (array $matches): string {
                            $value = html_entity_decode($matches[2], ENT_QUOTES | ENT_HTML5, 'UTF-8');
                            if (isset(self::$messages[$value])) {
                                $translated = self::$messages[$value];
                                if ($translated !== $value) {
                                    return $matches[1]
                                        . htmlspecialchars($translated, ENT_QUOTES | ENT_HTML5, 'UTF-8')
                                        . $matches[3];
                                }
                            }
                            return $matches[0];
                        },
                        $part
                    ) ?? $part;
                }
                $out .= $part;
                continue;
            }
            if ($skipDepth > 0) {
                $out .= $part;
                continue;
            }
            $out .= self::translateTextSegment($part, $phrases);
        }
        return $out;
    }

    private static function translateTextSegment(string $segment, array $phrases): string
    {
        if (!preg_match('/^(\s*)(.*?)(\s*)$/s', $segment, $m)) {
            return $segment;
        }
        $leading = $m[1];
        $core = $m[2];
        $trailing = $m[3];
        if ($core === '' || !preg_match('/[A-Za-zÀ-ÿ]/u', $core)) {
            return $segment;
        }
        $decoded = html_entity_decode($core, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $normalized = preg_replace('/\s+/u', ' ', trim($decoded)) ?? trim($decoded);
        if ($normalized === '') {
            return $segment;
        }

        $translated = null;
        if (isset(self::$messages[$normalized])) {
            $translated = self::$messages[$normalized];
        }
        if ($translated === null && self::$patterns) {
            foreach (self::$patterns as $pattern => $replacement) {
                if (preg_match($pattern, $normalized)) {
                    $result = preg_replace($pattern, $replacement, $normalized);
                    if ($result !== null) {
                        $translated = $result;
                    }
                    break;
                }
            }
        }
        if ($translated === null && $phrases) {
            $candidate = strtr($normalized, $phrases);
            if ($candidate !== $normalized) {
                $translated = $candidate;
            }
        }
        if ($translated === null || $translated === $normalized) {
            return $segment;
        }
        $encoded = htmlspecialchars($translated, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        return $leading . $encoded . $trailing;
    }
}

if (!function_exists('t')) {
    function t(string $text, array $params = []): string
    {
        return \Nidan\I18n\LangTools::t($text, $params);
    }
}
