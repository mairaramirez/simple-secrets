<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';

// Redirect if already logged in
if (Auth::check()) {
    redirect('dashboard.php');
}

// Check installation
if (!file_exists(__DIR__ . '/data/.installed')) {
    redirect('install.php');
}

$error   = '';
$expired = !empty($_GET['expired']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    CSRF::verify();
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if (empty($username) || empty($password)) {
        $error = 'Please enter your username/email and password.';
    } elseif (!Auth::attempt($username, $password)) {
        $config = require __DIR__ . '/config/app.php';
        $max    = $config['max_login_attempts'] ?? 5;
        $mins   = $config['lockout_minutes'] ?? 15;
        $error  = "Invalid credentials. After $max failed attempts your account is locked for $mins minutes.";
    } else {
        redirect('dashboard.php');
    }
}

$config = require __DIR__ . '/config/app.php';
$allowReg = $config['allow_registration'] ?? true;
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SimpleSecrets — Login</title>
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
            <p class="text-secondary mt-1 mb-0">Your self-hosted password vault</p>
        </div>

        <?php if ($expired): ?>
        <div class="alert alert-warning py-2 small">
            <i class="bi bi-clock me-1"></i>Your session expired. Please log in again.
        </div>
        <?php endif; ?>

        <?php if ($error): ?>
        <div class="alert alert-danger py-2 small">
            <i class="bi bi-exclamation-triangle-fill me-1"></i><?= e($error) ?>
        </div>
        <?php endif; ?>

        <form method="POST" novalidate autocomplete="on">
            <?= CSRF::field() ?>
            <div class="mb-3">
                <label for="username" class="form-label">Username or Email</label>
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-person"></i></span>
                    <input type="text" id="username" name="username" class="form-control"
                           value="<?= e($_POST['username'] ?? '') ?>"
                           autofocus autocomplete="username" required>
                </div>
            </div>
            <div class="mb-4">
                <label for="pwd" class="form-label">Password</label>
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-lock"></i></span>
                    <input type="password" id="pwd" name="password" class="form-control"
                           autocomplete="current-password" required>
                    <button class="btn btn-outline-secondary" type="button"
                            onclick="togglePwd(this,'pwd')">
                        <i class="bi bi-eye"></i>
                    </button>
                </div>
            </div>
            <button type="submit" class="btn btn-indigo w-100 fw-semibold">
                <i class="bi bi-box-arrow-in-right me-1"></i>Sign In
            </button>
        </form>

        <?php if ($allowReg): ?>
        <hr class="my-4" style="border-color:var(--ss-border)">
        <p class="text-center text-secondary small mb-0">
            New here? <a href="register.php" class="text-indigo">Create an account</a>
        </p>
        <?php endif; ?>

        <div class="mt-4 d-flex align-items-center justify-content-between">
            <small class="text-secondary">
                <i class="bi bi-shield-lock me-1"></i>AES-256-GCM encrypted
            </small>
            <button class="theme-toggle" id="themeToggle" title="Toggle theme" aria-label="Toggle theme">
                <i class="bi bi-sun-fill" id="themeIcon"></i>
            </button>
        </div>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script>
function togglePwd(btn, id) {
    const inp = document.getElementById(id);
    inp.type = inp.type === 'password' ? 'text' : 'password';
    btn.querySelector('i').className = inp.type === 'password' ? 'bi bi-eye' : 'bi bi-eye-slash';
}
</script>
</body>
</html>
