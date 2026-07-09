<?php
declare(strict_types=1);

class CSRF
{
    private const TOKEN_KEY = '_csrf_token';

    public static function token(): string
    {
        if (empty($_SESSION[self::TOKEN_KEY])) {
            $_SESSION[self::TOKEN_KEY] = bin2hex(random_bytes(32));
        }
        return $_SESSION[self::TOKEN_KEY];
    }

    public static function field(): string
    {
        return sprintf(
            '<input type="hidden" name="_csrf" value="%s">',
            htmlspecialchars(self::token(), ENT_QUOTES, 'UTF-8')
        );
    }

    public static function verify(): void
    {
        $token     = $_POST['_csrf'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        $expected  = $_SESSION[self::TOKEN_KEY] ?? '';
        if (!hash_equals($expected, $token)) {
            http_response_code(403);
            die('Invalid CSRF token. Please go back and try again.');
        }
    }

    public static function verifyAjax(): bool
    {
        $token    = $_POST['_csrf'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        $expected = $_SESSION[self::TOKEN_KEY] ?? '';
        return hash_equals($expected, $token);
    }
}
