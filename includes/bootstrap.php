<?php
declare(strict_types=1);

// ── Error handling ────────────────────────────────────────────────────────────
ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

// ── Timezone ──────────────────────────────────────────────────────────────────
date_default_timezone_set('UTC');

// ── Autoload classes ──────────────────────────────────────────────────────────
$baseDir = dirname(__DIR__);
require_once $baseDir . '/includes/Database.php';
require_once $baseDir . '/includes/Crypto.php';
require_once $baseDir . '/includes/Auth.php';
require_once $baseDir . '/includes/CSRF.php';
require_once $baseDir . '/includes/functions.php';

// ── Load config ───────────────────────────────────────────────────────────────
$config = require $baseDir . '/config/app.php';

// Override timezone if set
if (!empty($config['timezone'])) {
    date_default_timezone_set($config['timezone']);
}

// ── Load encryption key ───────────────────────────────────────────────────────
$keyFile = $baseDir . '/data/.key';
if (file_exists($keyFile)) {
    $hexKey = trim(file_get_contents($keyFile));
    Crypto::init($hexKey);
    $config['encryption_key'] = $hexKey;
}

// ── Init subsystems ───────────────────────────────────────────────────────────
Database::init($config['db']);
Auth::init($config);

// ── Start session ─────────────────────────────────────────────────────────────
Auth::startSession();

// ── Security headers ──────────────────────────────────────────────────────────
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; font-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:;");
