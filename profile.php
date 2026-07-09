<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/layout.php';
Auth::require();

$userId = Auth::id();
$user   = Auth::user();
$errors = [];
$tab    = $_GET['tab'] ?? 'profile';

// ── Update profile ────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['update_profile'])) {
    CSRF::verify();
    $email = trim($_POST['email'] ?? '');
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Invalid email address.';
    }
    if (empty($errors)) {
        $existing = Database::fetch('SELECT id FROM users WHERE email=? AND id!=?', [$email, $userId]);
        if ($existing) $errors[] = 'Email already in use.';
    }
    if (empty($errors)) {
        Database::query('UPDATE users SET email=? WHERE id=?', [$email, $userId]);
        Auth::audit($userId, 'update_profile', 'user', $userId);
        flash('success', 'Profile updated.');
        redirect('profile.php');
    }
}

// ── Change password ───────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['change_password'])) {
    CSRF::verify();
    $current = $_POST['current_password'] ?? '';
    $new     = $_POST['new_password'] ?? '';
    $confirm = $_POST['confirm_password'] ?? '';

    if (!password_verify($current, $user['password_hash'])) {
        $errors[] = 'Current password is incorrect.';
    }
    $pwErr = Auth::validatePasswordStrength($new);
    if ($pwErr) $errors[] = $pwErr;
    if ($new !== $confirm) $errors[] = 'New passwords do not match.';

    if (empty($errors)) {
        Database::query('UPDATE users SET password_hash=? WHERE id=?', [Auth::hashPassword($new), $userId]);
        Auth::audit($userId, 'change_password', 'user', $userId);
        flash('success', 'Password changed successfully.');
        redirect('profile.php');
    }
    $tab = 'security';
}

// Refresh user
$user = Database::fetch('SELECT * FROM users WHERE id=?', [$userId]);

// Stats
$stats = [
    'vaults'  => (int)(Database::fetch('SELECT COUNT(*) as c FROM vaults WHERE owner_id=?', [$userId])['c'] ?? 0),
    'secrets' => (int)(Database::fetch(
        'SELECT COUNT(*) as c FROM secrets s INNER JOIN vaults v ON v.id=s.vault_id WHERE v.owner_id=?',
        [$userId]
    )['c'] ?? 0),
    'shared'  => (int)(Database::fetch('SELECT COUNT(*) as c FROM shared_links WHERE created_by=?', [$userId])['c'] ?? 0),
];

// Recent activity
$activity = Database::fetchAll(
    'SELECT * FROM audit_log WHERE user_id=? ORDER BY created_at DESC LIMIT 20',
    [$userId]
);

pageHeader('My Profile', '');
?>

<?= renderFlashes() ?>

<div class="row g-4">
    <!-- Sidebar -->
    <div class="col-lg-3">
        <div class="ss-card text-center mb-3">
            <div class="avatar-circle-lg mx-auto mb-3">
                <?= strtoupper(substr($user['username'], 0, 1)) ?>
            </div>
            <h5 class="fw-bold mb-0"><?= e($user['username']) ?></h5>
            <p class="text-secondary small mb-2"><?= e($user['email']) ?></p>
            <span class="badge <?= $user['role'] === 'admin' ? 'bg-indigo' : 'bg-secondary' ?>">
                <?= e($user['role']) ?>
            </span>
        </div>
        <div class="ss-card">
            <div class="row g-3 text-center">
                <div class="col-4">
                    <div class="fw-bold" style="font-size:1.25rem;color:var(--ss-indigo-lt)"><?= $stats['vaults'] ?></div>
                    <div class="text-secondary" style="font-size:.75rem">Vaults</div>
                </div>
                <div class="col-4">
                    <div class="fw-bold" style="font-size:1.25rem;color:var(--ss-cyan)"><?= $stats['secrets'] ?></div>
                    <div class="text-secondary" style="font-size:.75rem">Secrets</div>
                </div>
                <div class="col-4">
                    <div class="fw-bold" style="font-size:1.25rem;color:var(--ss-green)"><?= $stats['shared'] ?></div>
                    <div class="text-secondary" style="font-size:.75rem">Shared</div>
                </div>
            </div>
        </div>
        <div class="text-secondary small mt-2 text-center">
            Member since <?= date('M Y', strtotime($user['created_at'])) ?>
        </div>
    </div>

    <!-- Main content -->
    <div class="col-lg-9">
        <ul class="nav nav-tabs mb-4" style="border-color:var(--ss-border)">
            <li class="nav-item">
                <a class="nav-link <?= $tab === 'profile' ? 'active' : 'text-secondary' ?>" href="?tab=profile">
                    <i class="bi bi-person me-1"></i>Profile
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $tab === 'security' ? 'active' : 'text-secondary' ?>" href="?tab=security">
                    <i class="bi bi-shield-lock me-1"></i>Security
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $tab === 'activity' ? 'active' : 'text-secondary' ?>" href="?tab=activity">
                    <i class="bi bi-clock-history me-1"></i>Activity
                </a>
            </li>
        </ul>

        <?php if (!empty($errors)): ?>
        <div class="alert alert-danger mb-3">
            <?php foreach ($errors as $e): ?><div><?= e($e) ?></div><?php endforeach; ?>
        </div>
        <?php endif; ?>

        <?php if ($tab === 'profile'): ?>
        <div class="ss-card">
            <h6 class="fw-semibold mb-3">Profile Information</h6>
            <form method="POST">
                <?= CSRF::field() ?>
                <div class="mb-3">
                    <label class="form-label">Username</label>
                    <input type="text" class="form-control" value="<?= e($user['username']) ?>" disabled>
                    <div class="form-text text-secondary">Username cannot be changed.</div>
                </div>
                <div class="mb-4">
                    <label class="form-label">Email</label>
                    <input type="email" name="email" class="form-control" value="<?= e($user['email']) ?>" required>
                </div>
                <button type="submit" name="update_profile" class="btn btn-indigo">
                    <i class="bi bi-save me-1"></i>Save Profile
                </button>
            </form>
        </div>

        <?php elseif ($tab === 'security'): ?>
        <div class="ss-card">
            <h6 class="fw-semibold mb-3">Change Password</h6>
            <form method="POST" autocomplete="off">
                <?= CSRF::field() ?>
                <div class="mb-3">
                    <label class="form-label">Current Password</label>
                    <input type="password" name="current_password" class="form-control" required autocomplete="current-password">
                </div>
                <div class="mb-3">
                    <label class="form-label">New Password</label>
                    <div class="input-group">
                        <input type="password" id="password" name="new_password" class="form-control" required autocomplete="new-password">
                        <button type="button" class="btn btn-outline-secondary" onclick="const i=document.getElementById('password');i.type=i.type==='password'?'text':'password'">
                            <i class="bi bi-eye"></i>
                        </button>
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
                    <label class="form-label">Confirm New Password</label>
                    <input type="password" name="confirm_password" class="form-control" required autocomplete="new-password">
                </div>
                <button type="submit" name="change_password" class="btn btn-indigo">
                    <i class="bi bi-shield-lock me-1"></i>Update Password
                </button>
            </form>
        </div>

        <div class="ss-card mt-3">
            <h6 class="fw-semibold mb-2 text-danger">Danger Zone</h6>
            <p class="text-secondary small">Session information:</p>
            <div class="d-flex flex-wrap gap-3 text-secondary small">
                <span><i class="bi bi-clock me-1"></i>Logged in <?= timeAgo(date('Y-m-d H:i:s', $_SESSION['login_at'] ?? time())) ?></span>
                <span><i class="bi bi-geo me-1"></i>IP: <?= e(Auth::clientIp()) ?></span>
                <span><i class="bi bi-calendar me-1"></i>Last login: <?= $user['last_login_at'] ? date('M j, Y H:i', strtotime($user['last_login_at'])) : 'first time' ?></span>
            </div>
            <a href="logout.php" class="btn btn-outline-danger mt-3">
                <i class="bi bi-box-arrow-right me-1"></i>Sign Out All Sessions
            </a>
        </div>

        <?php else: ?>
        <!-- Activity log -->
        <div class="ss-card p-0 overflow-hidden">
            <div class="px-4 py-3" style="background:#0f172a">
                <h6 class="fw-semibold mb-0">Recent Activity</h6>
            </div>
            <div style="max-height:500px;overflow-y:auto">
                <table class="table table-dark align-middle mb-0" style="font-size:.85rem">
                    <thead><tr style="background:#0f172a">
                        <th class="px-4">Time</th><th>Action</th><th>Resource</th><th>IP</th>
                    </tr></thead>
                    <tbody>
                    <?php foreach ($activity as $log): ?>
                    <tr>
                        <td class="px-4 text-secondary" style="white-space:nowrap">
                            <?= date('M j H:i', strtotime($log['created_at'])) ?>
                        </td>
                        <td><code class="text-secondary"><?= e($log['action']) ?></code></td>
                        <td class="text-secondary">
                            <?= e($log['resource_type'] ?? '') ?>
                            <?= $log['resource_id'] ? '#' . $log['resource_id'] : '' ?>
                        </td>
                        <td class="text-secondary font-monospace" style="font-size:.75rem">
                            <?= e($log['ip_address'] ?? '') ?>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                    <?php if (empty($activity)): ?>
                    <tr><td colspan="4" class="text-center text-secondary py-4">No activity yet</td></tr>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
        <?php endif; ?>
    </div>
</div>

<style>
.nav-tabs .nav-link { border-color: transparent; }
.nav-tabs .nav-link.active { background: var(--ss-surface); border-color: var(--ss-border) var(--ss-border) var(--ss-surface); color: var(--ss-text); }
.nav-tabs .nav-link:hover:not(.active) { color: var(--ss-text); border-color: transparent; }
</style>

<?php pageFooter(); ?>
