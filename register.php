<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';

$config = require __DIR__ . '/config/app.php';
if (!($config['allow_registration'] ?? true)) {
    http_response_code(403);
    die('Self-registration is disabled. Contact an administrator.');
}
if (Auth::check()) redirect('dashboard.php');
if (!file_exists(__DIR__ . '/data/.installed')) redirect('install.php');

$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    CSRF::verify();
    $username  = trim($_POST['username'] ?? '');
    $email     = trim($_POST['email'] ?? '');
    $password  = $_POST['password'] ?? '';
    $confirm   = $_POST['confirm'] ?? '';

    if (!preg_match('/^[a-zA-Z0-9_]{3,32}$/', $username)) {
        $errors[] = 'Username must be 3–32 alphanumeric/underscore characters.';
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Invalid email address.';
    }
    $pwErr = Auth::validatePasswordStrength($password);
    if ($pwErr) $errors[] = $pwErr;
    if ($password !== $confirm) $errors[] = 'Passwords do not match.';

    if (empty($errors)) {
        $existing = Database::fetch(
            'SELECT id FROM users WHERE username = ? OR email = ?',
            [$username, $email]
        );
        if ($existing) {
            $errors[] = 'Username or email already in use.';
        }
    }

    if (empty($errors)) {
        $hash = Auth::hashPassword($password);
        $active = ($config['require_admin_approval'] ?? false) ? 0 : 1;
        Database::insert(
            'INSERT INTO users (username, email, password_hash, role, is_active, created_at) VALUES (?,?,?,?,?,?)',
            [$username, $email, $hash, 'member', $active, date('Y-m-d H:i:s')]
        );
        if (!$active) {
            redirect('index.php?msg=pending');
        }
        Auth::attempt($username, $password);
        redirect('dashboard.php');
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SimpleSecrets — Register</title>
<script>(function(){var t=localStorage.getItem('ss-theme')||(window.matchMedia('(prefers-color-scheme: light)').matches?'light':'dark');document.documentElement.setAttribute('data-theme',t);document.documentElement.setAttribute('data-bs-theme',t);})();</script>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
<link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
<div class="login-container">
    <div class="login-card">
        <div class="text-center mb-4">
            <div class="logo-text"><i class="bi bi-shield-lock-fill me-1"></i>SimpleSecrets</div>
            <p class="text-secondary mt-1 mb-0">Create your account</p>
        </div>

        <?php if ($errors): ?>
        <div class="alert alert-danger">
            <?php foreach ($errors as $err): ?>
            <div><i class="bi bi-x-circle me-1"></i><?= e($err) ?></div>
            <?php endforeach; ?>
        </div>
        <?php endif; ?>

        <form method="POST" novalidate>
            <?= CSRF::field() ?>
            <div class="mb-3">
                <label class="form-label">Username</label>
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-person"></i></span>
                    <input type="text" name="username" class="form-control"
                           value="<?= e($_POST['username'] ?? '') ?>" required autocomplete="username">
                </div>
                <div class="form-text text-secondary">3–32 letters, numbers, underscores.</div>
            </div>
            <div class="mb-3">
                <label class="form-label">Email</label>
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-envelope"></i></span>
                    <input type="email" name="email" class="form-control"
                           value="<?= e($_POST['email'] ?? '') ?>" required autocomplete="email">
                </div>
            </div>
            <div class="mb-3">
                <label class="form-label">Password</label>
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-lock"></i></span>
                    <input type="password" id="password" name="password" class="form-control"
                           required autocomplete="new-password">
                    <button class="btn btn-outline-secondary" type="button"
                            onclick="togglePwd(this,'password')"><i class="bi bi-eye"></i></button>
                </div>
                <div class="mt-1">
                    <div class="bg-secondary rounded" style="height:4px">
                        <div id="strengthBar" class="strength-bar" style="width:0"></div>
                    </div>
                    <small id="strengthLabel" class="text-secondary"></small>
                </div>
                <div class="form-text text-secondary">Min 12 chars, uppercase, lowercase, digit.</div>
            </div>
            <div class="mb-4">
                <label class="form-label">Confirm Password</label>
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-lock-fill"></i></span>
                    <input type="password" name="confirm" class="form-control"
                           required autocomplete="new-password">
                </div>
            </div>
            <button type="submit" class="btn btn-indigo w-100 fw-semibold">
                <i class="bi bi-person-plus-fill me-1"></i>Create Account
            </button>
        </form>
        <hr class="my-4" style="border-color:var(--ss-border)">
        <p class="text-center text-secondary small mb-0">
            Already have an account? <a href="index.php" class="text-indigo">Sign in</a>
        </p>
        <div class="text-end mt-3">
            <button class="theme-toggle" id="themeToggle" title="Toggle theme" aria-label="Toggle theme">
                <i class="bi bi-sun-fill" id="themeIcon"></i>
            </button>
        </div>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script src="assets/js/app.js"></script>
<script>
function togglePwd(btn, id) {
    const inp = document.getElementById(id);
    inp.type = inp.type === 'password' ? 'text' : 'password';
    btn.querySelector('i').className = inp.type === 'password' ? 'bi bi-eye' : 'bi bi-eye-slash';
}
</script>
</body>
</html>
