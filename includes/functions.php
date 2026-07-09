<?php
declare(strict_types=1);

function e(mixed $v): string
{
    return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirect(string $url): never
{
    header('Location: ' . $url);
    exit;
}

function flash(string $type, string $message): void
{
    $_SESSION['_flash'][] = compact('type', 'message');
}

function getFlashes(): array
{
    $flashes = $_SESSION['_flash'] ?? [];
    unset($_SESSION['_flash']);
    return $flashes;
}

function renderFlashes(): string
{
    $html = '';
    foreach (getFlashes() as $f) {
        $cls = match($f['type']) {
            'success' => 'alert-success',
            'error'   => 'alert-danger',
            'warning' => 'alert-warning',
            default   => 'alert-info',
        };
        $html .= '<div class="alert ' . $cls . ' alert-dismissible fade show" role="alert">'
               . e($f['message'])
               . '<button type="button" class="btn-close" data-bs-dismiss="alert"></button>'
               . '</div>';
    }
    return $html;
}

function timeAgo(string $datetime): string
{
    $diff = time() - strtotime($datetime);
    if ($diff < 60)    return 'just now';
    if ($diff < 3600)  return floor($diff / 60) . 'm ago';
    if ($diff < 86400) return floor($diff / 3600) . 'h ago';
    return floor($diff / 86400) . 'd ago';
}

function secretTypeIcon(string $type): string
{
    return match($type) {
        'password' => 'bi-key-fill',
        'note'     => 'bi-sticky-fill',
        'env'      => 'bi-terminal-fill',
        'ssh'      => 'bi-hdd-network-fill',
        'api_key'  => 'bi-plug-fill',
        'credit_card' => 'bi-credit-card-fill',
        default    => 'bi-lock-fill',
    };
}

function secretTypeLabel(string $type): string
{
    return match($type) {
        'password'    => 'Password',
        'note'        => 'Secure Note',
        'env'         => 'Environment Variable',
        'ssh'         => 'SSH Key',
        'api_key'     => 'API Key',
        'credit_card' => 'Credit Card',
        default       => ucfirst($type),
    };
}

function userCanAccessVault(int $userId, int $vaultId, string $minPermission = 'read'): bool
{
    $levels = ['read' => 1, 'write' => 2, 'admin' => 3];
    $min    = $levels[$minPermission] ?? 1;

    $row = Database::fetch(
        'SELECT vm.permission, v.owner_id FROM vaults v
         LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
         WHERE v.id = ?',
        [$userId, $vaultId]
    );
    if (!$row) return false;
    if ((int)$row['owner_id'] === $userId) return true;
    return ($levels[$row['permission'] ?? ''] ?? 0) >= $min;
}

function getUserVaultPermission(int $userId, int $vaultId): string
{
    $row = Database::fetch(
        'SELECT v.owner_id, vm.permission FROM vaults v
         LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
         WHERE v.id = ?',
        [$userId, $vaultId]
    );
    if (!$row) return 'none';
    if ((int)$row['owner_id'] === $userId) return 'admin';
    return $row['permission'] ?? 'none';
}

function appUrl(): string
{
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host   = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $dir    = rtrim(dirname($_SERVER['SCRIPT_NAME'] ?? ''), '/');
    return $scheme . '://' . $host . $dir;
}

function maskSecret(string $value, int $visibleChars = 4): string
{
    $len = strlen($value);
    if ($len <= $visibleChars) return str_repeat('•', $len);
    return str_repeat('•', $len - $visibleChars) . substr($value, -$visibleChars);
}

function generatePassword(int $length = 20): string
{
    $chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+';
    $password = '';
    $max = strlen($chars) - 1;
    for ($i = 0; $i < $length; $i++) {
        $password .= $chars[random_int(0, $max)];
    }
    return $password;
}
