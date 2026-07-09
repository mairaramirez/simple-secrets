<?php
declare(strict_types=1);

/**
 * SimpleSecrets Installer
 * Run once, then delete or protect this file!
 */

$baseDir = __DIR__;
require_once $baseDir . '/includes/Database.php';
require_once $baseDir . '/includes/Crypto.php';
require_once $baseDir . '/includes/CSRF.php';
require_once $baseDir . '/includes/functions.php';

// Minimal session for CSRF
if (session_status() === PHP_SESSION_NONE) {
    session_name('SSINSTALL');
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict']);
    session_start();
}

$config  = require $baseDir . '/config/app.php';
$errors  = [];
$success = false;
$step    = 1;

// If already installed and lock file exists, block reinstall
$lockFile = $baseDir . '/data/.installed';
if (file_exists($lockFile)) {
    die('<h2 style="font-family:sans-serif;color:red;text-align:center;margin-top:4rem">Already installed.<br>Delete <code>data/.installed</code> to reinstall (this will NOT wipe the database).</h2>');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $adminUsername = trim($_POST['admin_username'] ?? '');
    $adminEmail    = trim($_POST['admin_email'] ?? '');
    $adminPassword = $_POST['admin_password'] ?? '';
    $adminConfirm  = $_POST['admin_confirm'] ?? '';
    $dbDriver      = $_POST['db_driver'] ?? 'sqlite';

    // Validations
    if (!preg_match('/^[a-zA-Z0-9_]{3,32}$/', $adminUsername)) {
        $errors[] = 'Username must be 3–32 alphanumeric/underscore characters.';
    }
    if (!filter_var($adminEmail, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Invalid email address.';
    }
    if (strlen($adminPassword) < 12) {
        $errors[] = 'Admin password must be at least 12 characters.';
    }
    if ($adminPassword !== $adminConfirm) {
        $errors[] = 'Passwords do not match.';
    }

    if ($dbDriver === 'mysql') {
        $dbHost = trim($_POST['db_host'] ?? 'localhost');
        $dbPort = (int)($_POST['db_port'] ?? 3306);
        $dbName = trim($_POST['db_name'] ?? '');
        $dbUser = trim($_POST['db_user'] ?? '');
        $dbPass = $_POST['db_password'] ?? '';
        if (!$dbName || !$dbUser) {
            $errors[] = 'MySQL database name and user are required.';
        }
    }

    if (empty($errors)) {
        try {
            // Generate and save encryption key
            $hexKey  = Crypto::generateKey();
            $keyFile = $baseDir . '/data/.key';
            if (!is_dir(dirname($keyFile))) {
                mkdir(dirname($keyFile), 0750, true);
            }
            file_put_contents($keyFile, $hexKey);
            chmod($keyFile, 0640);
            Crypto::init($hexKey);

            // Update config for DB
            if ($dbDriver === 'sqlite') {
                $config['db']['driver'] = 'sqlite';
            } else {
                $config['db']['driver']   = 'mysql';
                $config['db']['host']     = $dbHost;
                $config['db']['port']     = $dbPort;
                $config['db']['name']     = $dbName;
                $config['db']['user']     = $dbUser;
                $config['db']['password'] = $dbPass;
            }

            Database::init($config['db']);
            $pdo = Database::pdo();

            // ── Create schema ─────────────────────────────────────────────────
            $isSQLite = ($dbDriver === 'sqlite');
            $AUTO_INC = $isSQLite ? 'INTEGER PRIMARY KEY AUTOINCREMENT' : 'INT AUTO_INCREMENT PRIMARY KEY';
            $TEXT     = $isSQLite ? 'TEXT' : 'LONGTEXT';
            $ENGINE   = $isSQLite ? '' : 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';

            $tables = [
                "CREATE TABLE IF NOT EXISTS users (
                    id             $AUTO_INC,
                    username       VARCHAR(64)  NOT NULL UNIQUE,
                    email          VARCHAR(255) NOT NULL UNIQUE,
                    password_hash  VARCHAR(255) NOT NULL,
                    role           VARCHAR(16)  NOT NULL DEFAULT 'member',
                    is_active      INTEGER      NOT NULL DEFAULT 1,
                    created_at     DATETIME     NOT NULL,
                    last_login_at  DATETIME
                ) $ENGINE",

                "CREATE TABLE IF NOT EXISTS vaults (
                    id          $AUTO_INC,
                    name        VARCHAR(128) NOT NULL,
                    description VARCHAR(512),
                    color       VARCHAR(7)   NOT NULL DEFAULT '#4f46e5',
                    owner_id    INTEGER      NOT NULL,
                    created_at  DATETIME     NOT NULL,
                    updated_at  DATETIME     NOT NULL,
                    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
                ) $ENGINE",

                "CREATE TABLE IF NOT EXISTS vault_members (
                    id         $AUTO_INC,
                    vault_id   INTEGER     NOT NULL,
                    user_id    INTEGER     NOT NULL,
                    permission VARCHAR(16) NOT NULL DEFAULT 'read',
                    added_at   DATETIME    NOT NULL,
                    UNIQUE (vault_id, user_id),
                    FOREIGN KEY (vault_id) REFERENCES vaults(id)  ON DELETE CASCADE,
                    FOREIGN KEY (user_id)  REFERENCES users(id)   ON DELETE CASCADE
                ) $ENGINE",

                "CREATE TABLE IF NOT EXISTS secrets (
                    id           $AUTO_INC,
                    vault_id     INTEGER      NOT NULL,
                    name         VARCHAR(255) NOT NULL,
                    type         VARCHAR(32)  NOT NULL DEFAULT 'password',
                    encrypted_value $TEXT     NOT NULL,
                    username     VARCHAR(255),
                    url          VARCHAR(1024),
                    notes        $TEXT,
                    is_temporary INTEGER      NOT NULL DEFAULT 0,
                    expires_at   DATETIME,
                    created_by   INTEGER      NOT NULL,
                    updated_by   INTEGER,
                    created_at   DATETIME     NOT NULL,
                    updated_at   DATETIME     NOT NULL,
                    FOREIGN KEY (vault_id)   REFERENCES vaults(id) ON DELETE CASCADE,
                    FOREIGN KEY (created_by) REFERENCES users(id)  ON DELETE RESTRICT
                ) $ENGINE",

                "CREATE TABLE IF NOT EXISTS shared_links (
                    id            $AUTO_INC,
                    secret_id     INTEGER     NOT NULL,
                    token         VARCHAR(64) NOT NULL UNIQUE,
                    password_hash VARCHAR(255),
                    expires_at    DATETIME,
                    max_views     INTEGER,
                    view_count    INTEGER     NOT NULL DEFAULT 0,
                    created_by    INTEGER     NOT NULL,
                    created_at    DATETIME    NOT NULL,
                    FOREIGN KEY (secret_id)  REFERENCES secrets(id) ON DELETE CASCADE,
                    FOREIGN KEY (created_by) REFERENCES users(id)   ON DELETE CASCADE
                ) $ENGINE",

                "CREATE TABLE IF NOT EXISTS login_attempts (
                    id           $AUTO_INC,
                    attempt_key  VARCHAR(64) NOT NULL,
                    attempted_at DATETIME    NOT NULL
                ) $ENGINE",

                "CREATE TABLE IF NOT EXISTS audit_log (
                    id            $AUTO_INC,
                    user_id       INTEGER,
                    action        VARCHAR(64)  NOT NULL,
                    resource_type VARCHAR(64),
                    resource_id   INTEGER,
                    ip_address    VARCHAR(45),
                    meta          TEXT,
                    created_at    DATETIME     NOT NULL
                ) $ENGINE",
            ];

            foreach ($tables as $sql) {
                $pdo->exec($sql);
            }

            // ── Create admin user ─────────────────────────────────────────────
            $hash = password_hash($adminPassword, PASSWORD_BCRYPT, ['cost' => 12]);
            $now  = date('Y-m-d H:i:s');
            Database::insert(
                'INSERT INTO users (username, email, password_hash, role, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)',
                [$adminUsername, $adminEmail, $hash, 'admin', $now]
            );

            // ── Write lock file ───────────────────────────────────────────────
            file_put_contents($lockFile, date('c'));

            // ── Persist DB config if changed ──────────────────────────────────
            if ($dbDriver === 'mysql') {
                $cfgContent = file_get_contents($baseDir . '/config/app.php');
                // Patch the driver line in config
                $cfgContent = preg_replace("/'driver'\s*=>\s*'[^']*'/", "'driver' => 'mysql'", $cfgContent);
                $cfgContent = preg_replace("/'host'\s*=>\s*'[^']*'/",   "'host' => '$dbHost'", $cfgContent);
                $cfgContent = preg_replace("/'port'\s*=>\s*\d+/",       "'port' => $dbPort", $cfgContent);
                $cfgContent = preg_replace("/'name'\s*=>\s*'[^']*'/",   "'name' => '$dbName'", $cfgContent);
                $cfgContent = preg_replace("/'user'\s*=>\s*'[^']*'/",   "'user' => '$dbUser'", $cfgContent);
                $cfgContent = preg_replace("/'password'\s*=>\s*'[^']*'/","'password' => '$dbPass'", $cfgContent);
                file_put_contents($baseDir . '/config/app.php', $cfgContent);
            }

            $success = true;
            $step    = 2;

        } catch (Throwable $e) {
            $errors[] = 'Installation failed: ' . $e->getMessage();
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SimpleSecrets — Install</title>
<script>(function(){var t=localStorage.getItem('ss-theme')||(window.matchMedia('(prefers-color-scheme: light)').matches?'light':'dark');document.documentElement.setAttribute('data-theme',t);document.documentElement.setAttribute('data-bs-theme',t);})();</script>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
<style>
body { background: #0f172a; color: #e2e8f0; min-height: 100vh; display: flex; align-items: center; justify-content: center; }
.installer-card { background: #1e293b; border-radius: 1rem; padding: 2.5rem; max-width: 540px; width: 100%; box-shadow: 0 25px 50px rgba(0,0,0,.5); }
.logo { font-size: 2rem; font-weight: 800; background: linear-gradient(135deg,#818cf8,#38bdf8); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.form-control, .form-select { background: #0f172a; border-color: #334155; color: #e2e8f0; }
.form-control:focus, .form-select:focus { background: #0f172a; border-color: #818cf8; color: #e2e8f0; box-shadow: 0 0 0 .25rem rgba(129,140,248,.25); }
.btn-primary { background: linear-gradient(135deg,#6366f1,#3b82f6); border: none; }
.step-badge { display: inline-block; background: #6366f1; color: #fff; border-radius: 50%; width: 28px; height: 28px; line-height: 28px; text-align: center; font-weight: 700; margin-right: .5rem; }
</style>
</head>
<body>
<div class="installer-card">
    <div class="text-center mb-4">
        <div class="logo"><i class="bi bi-shield-lock-fill"></i> SimpleSecrets</div>
        <p class="text-secondary mt-1">One-time setup wizard</p>
    </div>

    <?php if ($success): ?>
    <div class="text-center">
        <div class="display-1 text-success mb-3"><i class="bi bi-check-circle-fill"></i></div>
        <h4>Installation complete!</h4>
        <p class="text-secondary">Your encryption key has been generated and stored in <code>data/.key</code>.<br>
        <strong>Back it up!</strong> Losing it means losing all secrets.</p>
        <div class="alert alert-warning text-start mt-3">
            <i class="bi bi-exclamation-triangle-fill me-1"></i>
            <strong>Security reminder:</strong> Delete or rename <code>install.php</code> now!
        </div>
        <a href="index.php" class="btn btn-primary btn-lg mt-2 w-100">
            <i class="bi bi-box-arrow-in-right me-1"></i> Go to Login
        </a>
    </div>
    <?php else: ?>

    <?php if ($errors): ?>
    <div class="alert alert-danger">
        <?php foreach ($errors as $e): ?>
        <div><i class="bi bi-x-circle-fill me-1"></i><?= htmlspecialchars($e) ?></div>
        <?php endforeach; ?>
    </div>
    <?php endif; ?>

    <form method="POST" novalidate>
        <h6 class="text-uppercase text-secondary mb-3" style="font-size:.75rem;letter-spacing:.1em">
            <span class="step-badge">1</span> Admin Account
        </h6>

        <div class="mb-3">
            <label class="form-label">Username</label>
            <input type="text" name="admin_username" class="form-control" value="<?= e($_POST['admin_username'] ?? 'admin') ?>" required autocomplete="off">
        </div>
        <div class="mb-3">
            <label class="form-label">Email</label>
            <input type="email" name="admin_email" class="form-control" value="<?= e($_POST['admin_email'] ?? '') ?>" required>
        </div>
        <div class="mb-3">
            <label class="form-label">Password <span class="text-secondary">(min 12 chars)</span></label>
            <input type="password" name="admin_password" class="form-control" required autocomplete="new-password">
        </div>
        <div class="mb-4">
            <label class="form-label">Confirm Password</label>
            <input type="password" name="admin_confirm" class="form-control" required>
        </div>

        <h6 class="text-uppercase text-secondary mb-3" style="font-size:.75rem;letter-spacing:.1em">
            <span class="step-badge">2</span> Database
        </h6>

        <div class="mb-3">
            <label class="form-label">Driver</label>
            <select name="db_driver" class="form-select" id="dbDriver" onchange="toggleDbFields()">
                <option value="sqlite" <?= ($_POST['db_driver'] ?? 'sqlite') === 'sqlite' ? 'selected' : '' ?>>SQLite (recommended for shared hosting)</option>
                <option value="mysql"  <?= ($_POST['db_driver'] ?? '') === 'mysql' ? 'selected' : '' ?>>MySQL / MariaDB</option>
            </select>
        </div>

        <div id="mysqlFields" style="display:none">
            <div class="row g-2 mb-2">
                <div class="col-8"><input type="text" name="db_host" class="form-control" placeholder="Host (localhost)" value="<?= e($_POST['db_host'] ?? 'localhost') ?>"></div>
                <div class="col-4"><input type="number" name="db_port" class="form-control" placeholder="Port" value="<?= e($_POST['db_port'] ?? '3306') ?>"></div>
            </div>
            <div class="mb-2"><input type="text" name="db_name" class="form-control" placeholder="Database name" value="<?= e($_POST['db_name'] ?? '') ?>"></div>
            <div class="mb-2"><input type="text" name="db_user" class="form-control" placeholder="Username" value="<?= e($_POST['db_user'] ?? '') ?>"></div>
            <div class="mb-3"><input type="password" name="db_password" class="form-control" placeholder="Password"></div>
        </div>

        <div class="alert alert-info py-2 small">
            <i class="bi bi-info-circle me-1"></i>
            A random 256-bit encryption key will be auto-generated and stored in <code>data/.key</code>.
        </div>

        <button type="submit" class="btn btn-primary w-100 btn-lg mt-2">
            <i class="bi bi-rocket-takeoff me-1"></i> Install SimpleSecrets
        </button>
    </form>

    <script>
    function toggleDbFields() {
        document.getElementById('mysqlFields').style.display =
            document.getElementById('dbDriver').value === 'mysql' ? '' : 'none';
    }
    toggleDbFields();
    </script>
    <?php endif; ?>
</div>
</body>
</html>
