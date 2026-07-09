<?php
declare(strict_types=1);

function pageHeader(string $title, string $activePage = ''): void
{
    $user = Auth::user();
    $appName = 'SimpleSecrets';
    ?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= e($title) ?> — <?= $appName ?></title>
<!-- Apply saved theme BEFORE any CSS loads to prevent flash -->
<script>
(function () {
    var t = localStorage.getItem('ss-theme') ||
            (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
    document.documentElement.setAttribute('data-theme', t);
    document.documentElement.setAttribute('data-bs-theme', t);
})();
</script>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
<link rel="stylesheet" href="<?= e(appUrl()) ?>/assets/css/style.css">
</head>
<body>
<nav class="navbar navbar-expand-lg ss-navbar">
    <div class="container-fluid px-4">
        <a class="navbar-brand fw-bold" href="dashboard.php">
            <i class="bi bi-shield-lock-fill me-1 text-indigo"></i><?= $appName ?>
        </a>
        <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navMain">
            <span class="navbar-toggler-icon"></span>
        </button>
        <div class="collapse navbar-collapse" id="navMain">
            <ul class="navbar-nav me-auto">
                <li class="nav-item">
                    <a class="nav-link <?= $activePage === 'dashboard' ? 'active' : '' ?>" href="dashboard.php">
                        <i class="bi bi-grid-fill me-1"></i>Dashboard
                    </a>
                </li>
                <li class="nav-item">
                    <a class="nav-link <?= $activePage === 'vaults' ? 'active' : '' ?>" href="vaults.php">
                        <i class="bi bi-safe2-fill me-1"></i>Vaults
                    </a>
                </li>
                <?php if (Auth::isAdmin()): ?>
                <li class="nav-item">
                    <a class="nav-link <?= $activePage === 'users' ? 'active' : '' ?>" href="users.php">
                        <i class="bi bi-people-fill me-1"></i>Users
                    </a>
                </li>
                <?php endif; ?>
            </ul>
            <ul class="navbar-nav align-items-center gap-2">
                <!-- Theme toggle -->
                <li class="nav-item">
                    <button class="theme-toggle" id="themeToggle" title="Toggle light/dark mode" aria-label="Toggle theme">
                        <i class="bi bi-sun-fill" id="themeIcon"></i>
                    </button>
                </li>
                <!-- User menu -->
                <li class="nav-item dropdown">
                    <a class="nav-link dropdown-toggle d-flex align-items-center gap-2" href="#" data-bs-toggle="dropdown">
                        <span class="avatar-circle"><?= strtoupper(substr($user['username'] ?? 'U', 0, 1)) ?></span>
                        <?= e($user['username'] ?? '') ?>
                        <?php if (Auth::isAdmin()): ?>
                        <span class="badge bg-indigo ms-1">Admin</span>
                        <?php endif; ?>
                    </a>
                    <ul class="dropdown-menu dropdown-menu-end">
                        <li><a class="dropdown-item" href="profile.php"><i class="bi bi-person-fill me-2"></i>Profile</a></li>
                        <li><hr class="dropdown-divider"></li>
                        <li><a class="dropdown-item text-danger" href="logout.php"><i class="bi bi-box-arrow-right me-2"></i>Logout</a></li>
                    </ul>
                </li>
            </ul>
        </div>
    </div>
</nav>
<main class="container-fluid px-4 py-4">
<?php
}

function pageFooter(): void
{
?>
</main>
<footer class="ss-footer text-center py-3 mt-4">
    <small><i class="bi bi-shield-lock me-1"></i>SimpleSecrets &mdash; All data is AES-256-GCM encrypted</small>
</footer>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script src="<?= e(appUrl()) ?>/assets/js/app.js"></script>
</body>
</html>
<?php
}
