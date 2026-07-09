<?php
declare(strict_types=1);

/**
 * Public shared secret viewer — NO authentication required.
 * This file is deliberately standalone (no Auth::require()).
 */

$baseDir = __DIR__;
require_once $baseDir . '/includes/Database.php';
require_once $baseDir . '/includes/Crypto.php';
require_once $baseDir . '/includes/functions.php';
require_once $baseDir . '/includes/CSRF.php';

// Load config & key
$config  = require $baseDir . '/config/app.php';
$keyFile = $baseDir . '/data/.key';
if (!file_exists($keyFile)) {
    die('Application not configured.');
}
Crypto::init(trim(file_get_contents($keyFile)));
Database::init($config['db']);

// Start minimal session for CSRF
if (session_status() === PHP_SESSION_NONE) {
    session_name('SSSHARE');
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict']);
    session_start();
}

// Security headers
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store, no-cache, must-revalidate');

$token   = $_GET['t'] ?? '';
$error   = '';
$secret  = null;
$decrypted = '';
$link    = null;

if (!preg_match('/^[A-Za-z0-9_\-]{20,64}$/', $token)) {
    $error = 'Invalid or missing share token.';
} else {
    $link = Database::fetch(
        'SELECT sl.*, s.name as secret_name, s.type as secret_type,
                s.encrypted_value, s.username as secret_username, s.url as secret_url,
                s.notes as secret_notes, s.expires_at as secret_expires_at,
                v.name as vault_name
         FROM shared_links sl
         INNER JOIN secrets s ON s.id = sl.secret_id
         INNER JOIN vaults v  ON v.id = s.vault_id
         WHERE sl.token = ?',
        [$token]
    );

    if (!$link) {
        $error = 'This share link does not exist or has been deleted.';
    } elseif ($link['expires_at'] && strtotime($link['expires_at']) < time()) {
        $error = 'This share link has expired.';
    } elseif ($link['max_views'] && $link['view_count'] >= $link['max_views']) {
        $error = 'This share link has reached its maximum number of views.';
    } elseif ($link['secret_expires_at'] && strtotime($link['secret_expires_at']) < time()) {
        $error = 'The shared secret has expired.';
    }
}

$needsPassword = $link && !empty($link['password_hash']) && !isset($_SESSION['share_' . $token]);
$unlocked      = false;

// Handle password submission
if ($link && !$error && $needsPassword && $_SERVER['REQUEST_METHOD'] === 'POST') {
    CSRF::verify();
    $pwd = $_POST['link_password'] ?? '';
    if (password_verify($pwd, $link['password_hash'])) {
        $_SESSION['share_' . $token] = true;
        $needsPassword = false;
        $unlocked = true;
    } else {
        $error = 'Incorrect password.';
    }
}

// Show secret
if ($link && !$error && !$needsPassword) {
    try {
        $decrypted = Crypto::decrypt($link['encrypted_value']);
    } catch (Throwable $e) {
        $error = 'Failed to decrypt secret. Please contact the sender.';
    }

    if (!$error) {
        // Increment view count
        Database::query(
            'UPDATE shared_links SET view_count = view_count + 1 WHERE id = ?',
            [$link['id']]
        );
        // Log access
        $ip = $_SERVER['HTTP_CF_CONNECTING_IP']
           ?? $_SERVER['HTTP_X_FORWARDED_FOR']
           ?? $_SERVER['REMOTE_ADDR']
           ?? '0.0.0.0';
        Database::query(
            'INSERT INTO audit_log (user_id, action, resource_type, resource_id, ip_address, created_at)
             VALUES (NULL, ?, ?, ?, ?, ?)',
            ['share_view', 'shared_link', $link['id'], $ip, date('Y-m-d H:i:s')]
        );
    }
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
        'env'         => 'Environment Variables',
        'ssh'         => 'SSH Key',
        'api_key'     => 'API Key',
        'credit_card' => 'Credit Card',
        default       => ucfirst($type),
    };
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SimpleSecrets — Shared Secret</title>
<meta name="robots" content="noindex, nofollow">
<script>(function(){var t=localStorage.getItem('ss-theme')||(window.matchMedia('(prefers-color-scheme: light)').matches?'light':'dark');document.documentElement.setAttribute('data-theme',t);document.documentElement.setAttribute('data-bs-theme',t);})();</script>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
<link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
<div class="shared-container">
    <div class="shared-card">
        <!-- Header -->
        <div class="text-center mb-4">
            <div class="logo-text mb-1"><i class="bi bi-shield-lock-fill me-1"></i>SimpleSecrets</div>
            <?php if (!$error && !$needsPassword && $link): ?>
            <p class="text-secondary small mb-0">A secret has been shared with you</p>
            <?php endif; ?>
        </div>

        <?php if ($error): ?>
        <!-- Error state -->
        <div class="text-center py-3">
            <div class="display-4 text-danger mb-3"><i class="bi bi-x-circle-fill"></i></div>
            <h5><?= e($error) ?></h5>
            <p class="text-secondary small">This link may have expired or been revoked.</p>
            <a href="index.php" class="btn btn-outline-secondary mt-2">
                <i class="bi bi-house me-1"></i>Go to App
            </a>
        </div>

        <?php elseif ($needsPassword): ?>
        <!-- Password gate -->
        <div class="text-center mb-3">
            <div class="display-5 mb-2" style="color:var(--ss-indigo-lt)"><i class="bi bi-shield-lock-fill"></i></div>
            <h6>This link is password protected</h6>
            <p class="text-secondary small">Enter the password provided by the sender.</p>
        </div>
        <form method="POST">
            <?= CSRF::field() ?>
            <div class="mb-3">
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-lock"></i></span>
                    <input type="password" name="link_password" class="form-control" placeholder="Password" required autofocus>
                    <button type="button" class="btn btn-outline-secondary" onclick="
                        const i=this.previousElementSibling;
                        i.type=i.type==='password'?'text':'password';
                        this.querySelector('i').className=i.type==='password'?'bi bi-eye':'bi bi-eye-slash';
                    "><i class="bi bi-eye"></i></button>
                </div>
            </div>
            <button type="submit" class="btn btn-indigo w-100">
                <i class="bi bi-unlock me-1"></i>Unlock
            </button>
        </form>

        <?php else: ?>
        <!-- Secret content -->
        <div class="mb-3">
            <div class="d-flex align-items-center gap-3 mb-3">
                <div class="secret-icon" style="width:44px;height:44px;font-size:1.3rem;border-radius:.625rem">
                    <i class="bi <?= secretTypeIcon($link['secret_type']) ?>"></i>
                </div>
                <div>
                    <h5 class="mb-0 fw-bold"><?= e($link['secret_name']) ?></h5>
                    <span class="type-tag mt-1">
                        <i class="bi <?= secretTypeIcon($link['secret_type']) ?>"></i>
                        <?= secretTypeLabel($link['secret_type']) ?>
                    </span>
                </div>
            </div>

            <!-- Secret value -->
            <div class="mb-3">
                <label class="form-label text-secondary small fw-semibold text-uppercase" style="letter-spacing:.05em">Secret Value</label>
                <div class="ss-card-sm d-flex align-items-center gap-2">
                    <code id="secretVal" class="flex-grow-1 text-break font-monospace"
                          data-value="<?= e($decrypted) ?>"
                          data-masked="<?= e(str_repeat('•', min(strlen($decrypted), 32))) ?>"
                          data-visible="0">
                        <?= str_repeat('•', min(strlen($decrypted), 32)) ?>
                    </code>
                    <div class="d-flex gap-1 flex-shrink-0">
                        <button class="btn btn-sm btn-outline-secondary" data-reveal="secretVal">
                            <i class="bi bi-eye"></i>
                        </button>
                        <button class="btn btn-sm btn-outline-secondary btn-copy" data-copy="<?= e($decrypted) ?>">
                            <i class="bi bi-clipboard me-1"></i>Copy
                        </button>
                    </div>
                </div>
            </div>

            <?php if ($link['secret_username']): ?>
            <div class="mb-3">
                <label class="form-label text-secondary small fw-semibold text-uppercase" style="letter-spacing:.05em">Username</label>
                <div class="ss-card-sm d-flex align-items-center gap-2">
                    <span class="flex-grow-1"><?= e($link['secret_username']) ?></span>
                    <button class="btn btn-sm btn-outline-secondary btn-copy" data-copy="<?= e($link['secret_username']) ?>">
                        <i class="bi bi-clipboard"></i>
                    </button>
                </div>
            </div>
            <?php endif; ?>

            <?php if ($link['secret_url']): ?>
            <div class="mb-3">
                <label class="form-label text-secondary small fw-semibold text-uppercase" style="letter-spacing:.05em">URL</label>
                <div class="ss-card-sm d-flex align-items-center gap-2">
                    <a href="<?= e($link['secret_url']) ?>" target="_blank" rel="noopener" class="flex-grow-1 text-truncate">
                        <?= e($link['secret_url']) ?>
                    </a>
                </div>
            </div>
            <?php endif; ?>

            <?php if ($link['secret_notes']): ?>
            <div class="mb-3">
                <label class="form-label text-secondary small fw-semibold text-uppercase" style="letter-spacing:.05em">Notes</label>
                <div class="ss-card-sm">
                    <pre class="mb-0" style="white-space:pre-wrap;font-size:.9rem;color:var(--ss-text)"><?= e($link['secret_notes']) ?></pre>
                </div>
            </div>
            <?php endif; ?>
        </div>

        <!-- Link metadata -->
        <div class="d-flex flex-wrap gap-3 text-secondary small border-top pt-3 mt-3" style="border-color:var(--ss-border)!important">
            <?php if ($link['expires_at']): ?>
            <span>
                <i class="bi bi-clock me-1"></i>
                Link expires <?= date('M j, Y H:i', strtotime($link['expires_at'])) ?> UTC
            </span>
            <?php endif; ?>
            <?php if ($link['max_views']): ?>
            <span>
                <i class="bi bi-eye me-1"></i>
                <?= (int)$link['view_count'] ?>/<?= $link['max_views'] ?> views used
            </span>
            <?php endif; ?>
        </div>

        <div class="mt-3 d-flex align-items-center justify-content-between">
            <small class="text-secondary">
                <i class="bi bi-shield-lock me-1"></i>
                AES-256-GCM · <a href="index.php" class="text-secondary">SimpleSecrets</a>
            </small>
            <button class="theme-toggle" id="themeToggle" title="Toggle theme" aria-label="Toggle theme">
                <i class="bi bi-sun-fill" id="themeIcon"></i>
            </button>
        </div>
        <?php endif; ?>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script src="assets/js/app.js"></script>
</body>
</html>
