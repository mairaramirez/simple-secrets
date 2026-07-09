<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/layout.php';
Auth::requireAdmin();

$userId = Auth::id();
$errors = [];
$action = $_GET['action'] ?? '';
$editId = (int)($_GET['id'] ?? 0);

// ── CREATE user ───────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['create_user'])) {
    CSRF::verify();
    $username = trim($_POST['username'] ?? '');
    $email    = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $role     = in_array($_POST['role'] ?? '', ['admin','member']) ? $_POST['role'] : 'member';
    $active   = (int)($_POST['is_active'] ?? 1);

    if (!preg_match('/^[a-zA-Z0-9_]{3,32}$/', $username)) $errors[] = 'Invalid username.';
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = 'Invalid email.';
    $pwErr = Auth::validatePasswordStrength($password);
    if ($pwErr) $errors[] = $pwErr;

    if (empty($errors)) {
        $exists = Database::fetch('SELECT id FROM users WHERE username=? OR email=?', [$username, $email]);
        if ($exists) { $errors[] = 'Username or email already in use.'; }
    }

    if (empty($errors)) {
        Database::insert(
            'INSERT INTO users (username, email, password_hash, role, is_active, created_at) VALUES (?,?,?,?,?,?)',
            [$username, $email, Auth::hashPassword($password), $role, $active, date('Y-m-d H:i:s')]
        );
        Auth::audit($userId, 'admin_create_user', 'user', null, ['username' => $username]);
        flash('success', 'User "' . $username . '" created.');
        redirect('users.php');
    }
}

// ── EDIT user ─────────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['edit_user'])) {
    CSRF::verify();
    $uid      = (int)$_POST['user_id'];
    $email    = trim($_POST['email'] ?? '');
    $role     = in_array($_POST['role'] ?? '', ['admin','member']) ? $_POST['role'] : 'member';
    $active   = (int)($_POST['is_active'] ?? 0);
    $password = $_POST['new_password'] ?? '';

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = 'Invalid email.';
    if ($password) {
        $pwErr = Auth::validatePasswordStrength($password);
        if ($pwErr) $errors[] = $pwErr;
    }
    // Prevent self-demotion
    if ($uid === $userId && $role !== 'admin') {
        $errors[] = 'You cannot remove your own admin role.';
    }

    if (empty($errors)) {
        if ($password) {
            Database::query(
                'UPDATE users SET email=?, role=?, is_active=?, password_hash=? WHERE id=?',
                [$email, $role, $active, Auth::hashPassword($password), $uid]
            );
        } else {
            Database::query(
                'UPDATE users SET email=?, role=?, is_active=? WHERE id=?',
                [$email, $role, $active, $uid]
            );
        }
        Auth::audit($userId, 'admin_edit_user', 'user', $uid);
        flash('success', 'User updated.');
        redirect('users.php');
    }
    $action = 'edit';
    $editId = $uid;
}

// ── TOGGLE active ─────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['toggle_active'])) {
    CSRF::verify();
    $uid     = (int)$_POST['user_id'];
    $current = (int)Database::fetch('SELECT is_active FROM users WHERE id=?', [$uid])['is_active'];
    if ($uid === $userId) { flash('error', 'Cannot deactivate your own account.'); redirect('users.php'); }
    Database::query('UPDATE users SET is_active=? WHERE id=?', [$current ? 0 : 1, $uid]);
    Auth::audit($userId, $current ? 'deactivate_user' : 'activate_user', 'user', $uid);
    flash('success', 'User ' . ($current ? 'deactivated' : 'activated') . '.');
    redirect('users.php');
}

// ── DELETE user ───────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_user'])) {
    CSRF::verify();
    $uid = (int)$_POST['user_id'];
    if ($uid === $userId) { flash('error', 'Cannot delete your own account.'); redirect('users.php'); }
    Database::query('DELETE FROM users WHERE id=?', [$uid]);
    Auth::audit($userId, 'admin_delete_user', 'user', $uid);
    flash('success', 'User deleted.');
    redirect('users.php');
}

// Load data
$users    = Database::fetchAll(
    'SELECT u.*,
        (SELECT COUNT(*) FROM vaults WHERE owner_id=u.id) as vault_count,
        (SELECT COUNT(*) FROM secrets s INNER JOIN vaults v ON v.id=s.vault_id WHERE v.owner_id=u.id) as secret_count
     FROM users u ORDER BY u.created_at DESC'
);
$editUser = $editId ? Database::fetch('SELECT * FROM users WHERE id=?', [$editId]) : null;

pageHeader('Users', 'users');
?>

<?= renderFlashes() ?>

<div class="d-flex justify-content-between align-items-center mb-4">
    <h4 class="mb-0 fw-bold"><i class="bi bi-people-fill me-2 text-indigo"></i>User Management</h4>
    <button class="btn btn-indigo" data-bs-toggle="modal" data-bs-target="#createUserModal">
        <i class="bi bi-person-plus me-1"></i>New User
    </button>
</div>

<?php if (!empty($errors)): ?>
<div class="alert alert-danger mb-3">
    <?php foreach ($errors as $e): ?><div><?= e($e) ?></div><?php endforeach; ?>
</div>
<?php endif; ?>

<!-- User table -->
<div class="ss-card p-0 overflow-hidden">
    <div class="table-responsive">
        <table class="table table-dark align-middle mb-0">
            <thead>
                <tr style="background:#0f172a">
                    <th class="px-4 py-3">User</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Vaults</th>
                    <th>Secrets</th>
                    <th>Last Login</th>
                    <th>Joined</th>
                    <th class="text-end px-4">Actions</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($users as $user): ?>
            <tr class="<?= !$user['is_active'] ? 'opacity-50' : '' ?>">
                <td class="px-4">
                    <div class="d-flex align-items-center gap-2">
                        <span class="avatar-circle"><?= strtoupper(substr($user['username'], 0, 1)) ?></span>
                        <div>
                            <div class="fw-semibold"><?= e($user['username']) ?>
                                <?php if ($user['id'] == $userId): ?>
                                <span class="badge bg-indigo ms-1" style="font-size:.6rem">You</span>
                                <?php endif; ?>
                            </div>
                            <div class="text-secondary" style="font-size:.8rem"><?= e($user['email']) ?></div>
                        </div>
                    </div>
                </td>
                <td>
                    <span class="badge <?= $user['role'] === 'admin' ? 'bg-indigo' : 'bg-secondary' ?>">
                        <?= e($user['role']) ?>
                    </span>
                </td>
                <td>
                    <span class="badge <?= $user['is_active'] ? 'bg-success' : 'bg-secondary' ?>">
                        <?= $user['is_active'] ? 'Active' : 'Inactive' ?>
                    </span>
                </td>
                <td class="text-secondary"><?= (int)$user['vault_count'] ?></td>
                <td class="text-secondary"><?= (int)$user['secret_count'] ?></td>
                <td class="text-secondary" style="font-size:.85rem">
                    <?= $user['last_login_at'] ? timeAgo($user['last_login_at']) : 'Never' ?>
                </td>
                <td class="text-secondary" style="font-size:.85rem">
                    <?= date('M j, Y', strtotime($user['created_at'])) ?>
                </td>
                <td class="text-end px-4">
                    <div class="d-flex gap-1 justify-content-end">
                        <button class="btn btn-sm btn-outline-secondary"
                                onclick="openEditModal(<?= htmlspecialchars(json_encode($user), ENT_QUOTES) ?>)">
                            <i class="bi bi-pencil"></i>
                        </button>
                        <?php if ($user['id'] != $userId): ?>
                        <form method="POST" class="d-inline">
                            <?= CSRF::field() ?>
                            <input type="hidden" name="user_id" value="<?= $user['id'] ?>">
                            <button type="submit" name="toggle_active" class="btn btn-sm btn-outline-<?= $user['is_active'] ? 'warning' : 'success' ?>"
                                    title="<?= $user['is_active'] ? 'Deactivate' : 'Activate' ?>">
                                <i class="bi bi-<?= $user['is_active'] ? 'person-dash' : 'person-check' ?>"></i>
                            </button>
                        </form>
                        <form method="POST" class="d-inline" data-confirm="Delete user &quot;<?= e($user['username']) ?>&quot;? This cannot be undone.">
                            <?= CSRF::field() ?>
                            <input type="hidden" name="user_id" value="<?= $user['id'] ?>">
                            <button type="submit" name="delete_user" class="btn btn-sm btn-outline-danger">
                                <i class="bi bi-trash"></i>
                            </button>
                        </form>
                        <?php endif; ?>
                    </div>
                </td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Audit log section -->
<h5 class="mt-4 mb-3 fw-semibold"><i class="bi bi-journal-text me-2 text-indigo"></i>Recent Audit Log</h5>
<?php
$auditLog = Database::fetchAll(
    'SELECT al.*, u.username FROM audit_log al
     LEFT JOIN users u ON u.id = al.user_id
     ORDER BY al.created_at DESC LIMIT 50'
);
?>
<div class="ss-card p-0 overflow-hidden">
    <div class="table-responsive" style="max-height:400px">
        <table class="table table-dark align-middle mb-0" style="font-size:.85rem">
            <thead style="position:sticky;top:0;background:#0f172a">
                <tr>
                    <th class="px-4 py-3">Time</th>
                    <th>User</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>IP</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($auditLog as $log): ?>
            <tr>
                <td class="px-4 text-secondary"><?= date('M j H:i:s', strtotime($log['created_at'])) ?></td>
                <td><?= e($log['username'] ?? '—') ?></td>
                <td>
                    <code class="text-secondary"><?= e($log['action']) ?></code>
                </td>
                <td class="text-secondary">
                    <?= e($log['resource_type'] ?? '') ?>
                    <?= $log['resource_id'] ? '#' . $log['resource_id'] : '' ?>
                </td>
                <td class="text-secondary font-monospace" style="font-size:.75rem"><?= e($log['ip_address'] ?? '') ?></td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Create User Modal -->
<div class="modal fade" id="createUserModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h5 class="modal-title"><i class="bi bi-person-plus me-2"></i>Create User</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form method="POST">
                <?= CSRF::field() ?>
                <div class="modal-body">
                    <div class="mb-3">
                        <label class="form-label">Username</label>
                        <input type="text" name="username" class="form-control" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Email</label>
                        <input type="email" name="email" class="form-control" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Password</label>
                        <div class="input-group">
                            <input type="text" name="password" class="form-control" id="newUserPwd" required>
                            <button type="button" class="btn btn-outline-secondary" onclick="genPwd()">
                                <i class="bi bi-shuffle"></i>
                            </button>
                        </div>
                        <div class="form-text text-secondary">Min 12 chars, upper, lower, digit.</div>
                    </div>
                    <div class="row g-3">
                        <div class="col-6">
                            <label class="form-label">Role</label>
                            <select name="role" class="form-select">
                                <option value="member">Member</option>
                                <option value="admin">Admin</option>
                            </select>
                        </div>
                        <div class="col-6">
                            <label class="form-label">Status</label>
                            <select name="is_active" class="form-select">
                                <option value="1">Active</option>
                                <option value="0">Inactive</option>
                            </select>
                        </div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" name="create_user" class="btn btn-indigo">Create User</button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Edit User Modal -->
<div class="modal fade" id="editUserModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h5 class="modal-title"><i class="bi bi-pencil me-2"></i>Edit User — <span id="editUsername"></span></h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form method="POST">
                <?= CSRF::field() ?>
                <input type="hidden" name="user_id" id="editUserId">
                <div class="modal-body">
                    <div class="mb-3">
                        <label class="form-label">Email</label>
                        <input type="email" name="email" id="editEmail" class="form-control" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">New Password <span class="text-secondary">(leave blank to keep)</span></label>
                        <input type="text" name="new_password" class="form-control" autocomplete="new-password">
                    </div>
                    <div class="row g-3">
                        <div class="col-6">
                            <label class="form-label">Role</label>
                            <select name="role" id="editRole" class="form-select">
                                <option value="member">Member</option>
                                <option value="admin">Admin</option>
                            </select>
                        </div>
                        <div class="col-6">
                            <label class="form-label">Status</label>
                            <select name="is_active" id="editActive" class="form-select">
                                <option value="1">Active</option>
                                <option value="0">Inactive</option>
                            </select>
                        </div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" name="edit_user" class="btn btn-indigo">Save Changes</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
function openEditModal(user) {
    document.getElementById('editUserId').value   = user.id;
    document.getElementById('editUsername').textContent = user.username;
    document.getElementById('editEmail').value    = user.email;
    document.getElementById('editRole').value     = user.role;
    document.getElementById('editActive').value   = user.is_active;
    new bootstrap.Modal(document.getElementById('editUserModal')).show();
}
function genPwd() {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^';
    const arr = new Uint8Array(16);
    crypto.getRandomValues(arr);
    let pwd = '';
    for (const b of arr) pwd += chars[b % chars.length];
    document.getElementById('newUserPwd').value = pwd;
    navigator.clipboard.writeText(pwd).catch(() => {});
}
</script>

<?php pageFooter(); ?>
