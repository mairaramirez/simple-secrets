<?php
declare(strict_types=1);

class Auth
{
    private static array $config = [];

    public static function init(array $config): void
    {
        self::$config = $config;
    }

    // ── Session ──────────────────────────────────────────────────────────────

    public static function startSession(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            session_name(self::$config['session_name'] ?? 'SSVAULT');
            session_set_cookie_params([
                'lifetime' => 0,
                'path'     => '/',
                'secure'   => self::isHttps(),
                'httponly' => true,
                'samesite' => 'Strict',
            ]);
            session_start();
        }
        // Regenerate session id periodically to prevent fixation
        if (empty($_SESSION['_initiated'])) {
            session_regenerate_id(true);
            $_SESSION['_initiated'] = true;
        }
    }

    // ── Authentication ────────────────────────────────────────────────────────

    public static function attempt(string $username, string $password): bool
    {
        // Rate-limit by username + IP
        $ip  = self::clientIp();
        $key = md5($username . '|' . $ip);
        if (self::isLockedOut($key)) {
            return false;
        }

        $user = Database::fetch(
            'SELECT * FROM users WHERE (username = ? OR email = ?) AND is_active = 1',
            [$username, $username]
        );

        if (!$user || !password_verify($password, $user['password_hash'])) {
            self::recordFailedAttempt($key);
            self::audit(null, 'login_failed', 'user', null, ['username' => $username]);
            return false;
        }

        self::clearAttempts($key);
        self::loginUser($user);
        return true;
    }

    public static function loginUser(array $user): void
    {
        session_regenerate_id(true);
        $_SESSION['user_id']   = $user['id'];
        $_SESSION['username']  = $user['username'];
        $_SESSION['role']      = $user['role'];
        $_SESSION['login_at']  = time();

        Database::query(
            'UPDATE users SET last_login_at = ? WHERE id = ?',
            [date('Y-m-d H:i:s'), $user['id']]
        );
        self::audit($user['id'], 'login', 'user', $user['id']);
    }

    public static function logout(): void
    {
        $userId = self::id();
        self::audit($userId, 'logout', 'user', $userId);
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', time() - 3600, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
        }
        session_destroy();
    }

    // ── Session helpers ───────────────────────────────────────────────────────

    public static function check(): bool
    {
        if (empty($_SESSION['user_id'])) {
            return false;
        }
        $lifetime = self::$config['session_lifetime'] ?? 7200;
        if ((time() - ($_SESSION['login_at'] ?? 0)) > $lifetime) {
            self::logout();
            return false;
        }
        return true;
    }

    public static function require(): void
    {
        if (!self::check()) {
            header('Location: index.php?expired=1');
            exit;
        }
    }

    public static function requireAdmin(): void
    {
        self::require();
        if ($_SESSION['role'] !== 'admin') {
            http_response_code(403);
            die('Access denied.');
        }
    }

    public static function id(): ?int
    {
        return isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null;
    }

    public static function user(): ?array
    {
        if (!self::check()) return null;
        return Database::fetch('SELECT * FROM users WHERE id = ?', [self::id()]);
    }

    public static function isAdmin(): bool
    {
        return ($_SESSION['role'] ?? '') === 'admin';
    }

    // ── Password ──────────────────────────────────────────────────────────────

    public static function hashPassword(string $password): string
    {
        $cost = self::$config['bcrypt_cost'] ?? 12;
        return password_hash($password, PASSWORD_BCRYPT, ['cost' => $cost]);
    }

    public static function validatePasswordStrength(string $password): ?string
    {
        if (strlen($password) < 12) {
            return 'Password must be at least 12 characters.';
        }
        if (!preg_match('/[A-Z]/', $password)) {
            return 'Password must contain at least one uppercase letter.';
        }
        if (!preg_match('/[a-z]/', $password)) {
            return 'Password must contain at least one lowercase letter.';
        }
        if (!preg_match('/[0-9]/', $password)) {
            return 'Password must contain at least one digit.';
        }
        return null;
    }

    // ── Rate limiting (stored in DB) ──────────────────────────────────────────

    private static function isLockedOut(string $key): bool
    {
        $max     = self::$config['max_login_attempts'] ?? 5;
        $minutes = self::$config['lockout_minutes'] ?? 15;
        $since   = date('Y-m-d H:i:s', strtotime("-{$minutes} minutes"));

        $row = Database::fetch(
            'SELECT COUNT(*) as cnt FROM login_attempts WHERE attempt_key = ? AND attempted_at > ?',
            [$key, $since]
        );
        return (int)($row['cnt'] ?? 0) >= $max;
    }

    private static function recordFailedAttempt(string $key): void
    {
        Database::query(
            'INSERT INTO login_attempts (attempt_key, attempted_at) VALUES (?, ?)',
            [$key, date('Y-m-d H:i:s')]
        );
    }

    private static function clearAttempts(string $key): void
    {
        Database::query('DELETE FROM login_attempts WHERE attempt_key = ?', [$key]);
    }

    // ── Audit log ─────────────────────────────────────────────────────────────

    public static function audit(?int $userId, string $action, string $resourceType, ?int $resourceId, array $meta = []): void
    {
        Database::query(
            'INSERT INTO audit_log (user_id, action, resource_type, resource_id, ip_address, meta, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)',
            [
                $userId,
                $action,
                $resourceType,
                $resourceId,
                self::clientIp(),
                $meta ? json_encode($meta) : null,
                date('Y-m-d H:i:s'),
            ]
        );
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    public static function clientIp(): string
    {
        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'] as $h) {
            if (!empty($_SERVER[$h])) {
                return explode(',', $_SERVER[$h])[0];
            }
        }
        return '0.0.0.0';
    }

    private static function isHttps(): bool
    {
        return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['SERVER_PORT'] ?? 80) == 443);
    }
}
