<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/layout.php';
Auth::require();

$userId  = Auth::id();
$action  = $_GET['action'] ?? '';
$vaultId = (int)($_GET['id'] ?? 0);
$errors  = [];

// ── DELETE vault ──────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_vault'])) {
    CSRF::verify();
    $vid = (int)$_POST['vault_id'];
    if (userCanAccessVault($userId, $vid, 'admin')) {
        Database::query('DELETE FROM vaults WHERE id = ?', [$vid]);
        Auth::audit($userId, 'delete_vault', 'vault', $vid);
        flash('success', 'Vault deleted.');
    }
    redirect('vaults.php');
}

// ── CREATE vault ──────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['create_vault'])) {
    CSRF::verify();
    $name  = trim($_POST['name'] ?? '');
    $desc  = trim($_POST['description'] ?? '');
    $color = $_POST['color'] ?? '#6366f1';
    if (!preg_match('/^#[0-9a-fA-F]{6}$/', $color)) $color = '#6366f1';
    if (strlen($name) < 1 || strlen($name) > 128) {
        $errors[] = 'Vault name is required (max 128 chars).';
    }
    if (empty($errors)) {
        $now = date('Y-m-d H:i:s');
        $id  = Database::insert(
            'INSERT INTO vaults (name, description, color, owner_id, created_at, updated_at) VALUES (?,?,?,?,?,?)',
            [$name, $desc ?: null, $color, $userId, $now, $now]
        );
        Auth::audit($userId, 'create_vault', 'vault', (int)$id);
        flash('success', 'Vault "' . $name . '" created.');
        redirect('vault.php?id=' . $id);
    }
    $action = 'create';
}

// ── EDIT vault ────────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['edit_vault'])) {
    CSRF::verify();
    $vid   = (int)$_POST['vault_id'];
    $name  = trim($_POST['name'] ?? '');
    $desc  = trim($_POST['description'] ?? '');
    $color = $_POST['color'] ?? '#6366f1';
    if (!preg_match('/^#[0-9a-fA-F]{6}$/', $color)) $color = '#6366f1';
    if (!userCanAccessVault($userId, $vid, 'admin')) {
        flash('error', 'Access denied.');
        redirect('vaults.php');
    }
    if (strlen($name) < 1 || strlen($name) > 128) {
        $errors[] = 'Vault name is required.';
    }
    if (empty($errors)) {
        Database::query(
            'UPDATE vaults SET name=?, description=?, color=?, updated_at=? WHERE id=?',
            [$name, $desc ?: null, $color, date('Y-m-d H:i:s'), $vid]
        );
        Auth::audit($userId, 'edit_vault', 'vault', $vid);
        flash('success', 'Vault updated.');
        redirect('vault.php?id=' . $vid);
    }
}

// ── MANAGE MEMBERS ────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['add_member'])) {
    CSRF::verify();
    $vid        = (int)$_POST['vault_id'];
    $memberEmail = trim($_POST['member_email'] ?? '');
    $permission = $_POST['permission'] ?? 'read';
    if (!in_array($permission, ['read', 'write', 'admin'])) $permission = 'read';

    if (!userCanAccessVault($userId, $vid, 'admin')) {
        flash('error', 'Access denied.');
        redirect('vaults.php');
    }
    $member = Database::fetch('SELECT id FROM users WHERE email = ? AND is_active = 1', [$memberEmail]);
    if (!$member) {
        flash('error', 'User not found: ' . $memberEmail);
    } else {
        $vault = Database::fetch('SELECT owner_id FROM vaults WHERE id = ?', [$vid]);
        if ((int)$member['id'] === (int)$vault['owner_id']) {
            flash('warning', 'Cannot add vault owner as member.');
        } else {
            // Upsert: works on both SQLite (3.24+) and MySQL
            if (Database::driver() === 'mysql') {
                Database::query(
                    'INSERT INTO vault_members (vault_id, user_id, permission, added_at)
                     VALUES (?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE permission=VALUES(permission)',
                    [$vid, $member['id'], $permission, date('Y-m-d H:i:s')]
                );
            } else {
                Database::query(
                    'INSERT INTO vault_members (vault_id, user_id, permission, added_at)
                     VALUES (?, ?, ?, ?)
                     ON CONFLICT(vault_id, user_id) DO UPDATE SET permission=excluded.permission',
                    [$vid, $member['id'], $permission, date('Y-m-d H:i:s')]
                );
            }
            Auth::audit($userId, 'add_vault_member', 'vault', $vid, ['member_id' => $member['id']]);
            flash('success', 'Member added/updated.');
        }
    }
    redirect('vaults.php?action=members&id=' . $vid);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['remove_member'])) {
    CSRF::verify();
    $vid      = (int)$_POST['vault_id'];
    $memberId = (int)$_POST['member_id'];
    if (!userCanAccessVault($userId, $vid, 'admin')) {
        flash('error', 'Access denied.');
        redirect('vaults.php');
    }
    Database::query('DELETE FROM vault_members WHERE vault_id = ? AND user_id = ?', [$vid, $memberId]);
    Auth::audit($userId, 'remove_vault_member', 'vault', $vid, ['member_id' => $memberId]);
    flash('success', 'Member removed.');
    redirect('vaults.php?action=members&id=' . $vid);
}

// ── Load vaults ───────────────────────────────────────────────────────────────
$vaultNow = date('Y-m-d H:i:s');
$vaults = Database::fetchAll(
    'SELECT v.*, u.username as owner_name,
            (SELECT COUNT(*) FROM secrets s WHERE s.vault_id = v.id AND (s.expires_at IS NULL OR s.expires_at > ?)) as secret_count,
            COALESCE(vm.permission, CASE WHEN v.owner_id = ? THEN "admin" ELSE NULL END) as my_permission
     FROM vaults v
     LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
     LEFT JOIN users u ON u.id = v.owner_id
     WHERE v.owner_id = ? OR vm.user_id = ?
     ORDER BY v.updated_at DESC',
    [$vaultNow, $userId, $userId, $userId, $userId]
);

// Members management
$editVault   = null;
$members     = [];
if (($action === 'members' || $action === 'edit') && $vaultId) {
    $editVault = Database::fetch('SELECT * FROM vaults WHERE id = ?', [$vaultId]);
    if (!$editVault || !userCanAccessVault($userId, $vaultId, 'read')) {
        flash('error', 'Vault not found.');
        redirect('vaults.php');
    }
    if ($action === 'members') {
        $members = Database::fetchAll(
            'SELECT vm.*, u.username, u.email FROM vault_members vm
             INNER JOIN users u ON u.id = vm.user_id WHERE vm.vault_id = ?',
            [$vaultId]
        );
    }
}

$colors = ['#6366f1','#3b82f6','#0ea5e9','#10b981','#f59e0b','#ef4444','#8b5cf6','#ec4899'];

pageHeader('Vaults', 'vaults');
?>

<?= renderFlashes() ?>

<div class="d-flex justify-content-between align-items-center mb-4">
    <h4 class="mb-0 fw-bold"><i class="bi bi-safe2-fill me-2 text-indigo"></i>Vaults</h4>
    <button class="btn btn-indigo" data-bs-toggle="modal" data-bs-target="#createVaultModal">
        <i class="bi bi-plus-lg me-1"></i>New Vault
    </button>
</div>

<?php if (!empty($errors)): ?>
<div class="alert alert-danger">
    <?php foreach ($errors as $e): ?><div><?= e($e) ?></div><?php endforeach; ?>
</div>
<?php endif; ?>

<?php if (empty($vaults)): ?>
<div class="ss-card text-center py-5">
    <i class="bi bi-safe2 display-3 text-secondary d-block mb-3"></i>
    <h5 class="text-secondary">No vaults yet</h5>
    <p class="text-secondary">Create a vault to organize your secrets.</p>
    <button class="btn btn-indigo" data-bs-toggle="modal" data-bs-target="#createVaultModal">
        <i class="bi bi-plus-lg me-1"></i>Create Your First Vault
    </button>
</div>
<?php else: ?>
<div class="row g-3">
    <?php foreach ($vaults as $vault): ?>
    <div class="col-md-6 col-lg-4">
        <div class="vault-card h-100" style="cursor:default">
            <div class="d-flex justify-content-between align-items-start mb-2">
                <div class="vault-icon" style="background:<?= e($vault['color']) ?>22;color:<?= e($vault['color']) ?>">
                    <i class="bi bi-safe2-fill"></i>
                </div>
                <?php if ($vault['my_permission'] === 'admin'): ?>
                <div class="dropdown">
                    <button class="btn btn-sm btn-outline-secondary" data-bs-toggle="dropdown">
                        <i class="bi bi-three-dots"></i>
                    </button>
                    <ul class="dropdown-menu dropdown-menu-end">
                        <li><a class="dropdown-item" href="vault.php?id=<?= $vault['id'] ?>">
                            <i class="bi bi-eye me-2"></i>Open</a></li>
                        <li><a class="dropdown-item" href="vaults.php?action=members&id=<?= $vault['id'] ?>">
                            <i class="bi bi-people me-2"></i>Members</a></li>
                        <li><a class="dropdown-item" href="vaults.php?action=edit&id=<?= $vault['id'] ?>">
                            <i class="bi bi-pencil me-2"></i>Edit</a></li>
                        <li><hr class="dropdown-divider"></li>
                        <li>
                            <form method="POST" data-confirm="Delete vault &quot;<?= e($vault['name']) ?>&quot; and ALL its secrets? This cannot be undone.">
                                <?= CSRF::field() ?>
                                <input type="hidden" name="vault_id" value="<?= $vault['id'] ?>">
                                <button type="submit" name="delete_vault" class="dropdown-item text-danger">
                                    <i class="bi bi-trash me-2"></i>Delete
                                </button>
                            </form>
                        </li>
                    </ul>
                </div>
                <?php endif; ?>
            </div>

            <a href="vault.php?id=<?= $vault['id'] ?>" class="text-decoration-none text-reset d-block">
                <div class="fw-semibold mb-1"><?= e($vault['name']) ?></div>
                <?php if ($vault['description']): ?>
                <div class="text-secondary small text-truncate mb-2"><?= e($vault['description']) ?></div>
                <?php endif; ?>
            </a>

            <div class="d-flex align-items-center gap-2 mt-auto">
                <small class="text-secondary">
                    <i class="bi bi-lock-fill me-1"></i><?= $vault['secret_count'] ?> secret<?= $vault['secret_count'] != 1 ? 's' : '' ?>
                </small>
                <span class="ms-auto badge bg-secondary text-uppercase" style="font-size:.6rem">
                    <?= e($vault['my_permission'] ?? 'read') ?>
                </span>
                <?php if ($vault['owner_id'] !== $userId): ?>
                <small class="text-secondary">by <?= e($vault['owner_name']) ?></small>
                <?php endif; ?>
            </div>
        </div>
    </div>
    <?php endforeach; ?>
</div>
<?php endif; ?>

<!-- Members management panel -->
<?php if ($action === 'members' && $editVault): ?>
<div class="mt-4 ss-card">
    <h5 class="fw-semibold mb-3">
        <i class="bi bi-people-fill me-2 text-indigo"></i>Members — <?= e($editVault['name']) ?>
    </h5>
    <?php if (userCanAccessVault($userId, $vaultId, 'admin')): ?>
    <form method="POST" class="row g-2 mb-3">
        <?= CSRF::field() ?>
        <input type="hidden" name="vault_id" value="<?= $vaultId ?>">
        <div class="col-md-6">
            <input type="email" name="member_email" class="form-control" placeholder="User email" required>
        </div>
        <div class="col-md-3">
            <select name="permission" class="form-select">
                <option value="read">Read</option>
                <option value="write">Write</option>
                <option value="admin">Admin</option>
            </select>
        </div>
        <div class="col-md-3">
            <button type="submit" name="add_member" class="btn btn-indigo w-100">
                <i class="bi bi-person-plus me-1"></i>Add Member
            </button>
        </div>
    </form>
    <?php endif; ?>

    <?php if (empty($members)): ?>
    <p class="text-secondary text-center py-3">No members yet. Only the owner has access.</p>
    <?php else: ?>
    <div class="table-responsive">
        <table class="table table-dark align-middle">
            <thead><tr>
                <th>User</th><th>Email</th><th>Permission</th><th></th>
            </tr></thead>
            <tbody>
            <?php foreach ($members as $m): ?>
            <tr>
                <td>
                    <div class="d-flex align-items-center gap-2">
                        <span class="avatar-circle"><?= strtoupper(substr($m['username'], 0, 1)) ?></span>
                        <?= e($m['username']) ?>
                    </div>
                </td>
                <td class="text-secondary"><?= e($m['email']) ?></td>
                <td>
                    <span class="badge bg-indigo"><?= e($m['permission']) ?></span>
                </td>
                <td class="text-end">
                    <?php if (userCanAccessVault($userId, $vaultId, 'admin')): ?>
                    <form method="POST" class="d-inline" data-confirm="Remove this member?">
                        <?= CSRF::field() ?>
                        <input type="hidden" name="vault_id" value="<?= $vaultId ?>">
                        <input type="hidden" name="member_id" value="<?= $m['user_id'] ?>">
                        <button type="submit" name="remove_member" class="btn btn-sm btn-outline-danger">
                            <i class="bi bi-person-dash"></i>
                        </button>
                    </form>
                    <?php endif; ?>
                </td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php endif; ?>
    <a href="vault.php?id=<?= $vaultId ?>" class="btn btn-outline-secondary mt-2">
        <i class="bi bi-arrow-left me-1"></i>Back to Vault
    </a>
</div>
<?php endif; ?>

<!-- Edit vault panel -->
<?php if ($action === 'edit' && $editVault): ?>
<div class="mt-4 ss-card" style="max-width:500px">
    <h5 class="fw-semibold mb-3"><i class="bi bi-pencil me-2 text-indigo"></i>Edit Vault</h5>
    <form method="POST">
        <?= CSRF::field() ?>
        <input type="hidden" name="vault_id" value="<?= $editVault['id'] ?>">
        <div class="mb-3">
            <label class="form-label">Name</label>
            <input type="text" name="name" class="form-control" value="<?= e($editVault['name']) ?>" required>
        </div>
        <div class="mb-3">
            <label class="form-label">Description</label>
            <input type="text" name="description" class="form-control" value="<?= e($editVault['description'] ?? '') ?>">
        </div>
        <div class="mb-4">
            <label class="form-label">Color</label>
            <div class="d-flex gap-2 flex-wrap">
                <?php foreach ($colors as $c): ?>
                <label class="d-flex align-items-center">
                    <input type="radio" name="color" value="<?= $c ?>" class="d-none"
                           <?= $editVault['color'] === $c ? 'checked' : '' ?>>
                    <span class="d-block rounded-circle" style="width:28px;height:28px;background:<?= $c ?>;cursor:pointer;
                          border:3px solid <?= $editVault['color'] === $c ? '#fff' : 'transparent' ?>;
                          box-shadow:0 0 0 2px <?= $editVault['color'] === $c ? $c : 'transparent' ?>"></span>
                </label>
                <?php endforeach; ?>
            </div>
        </div>
        <div class="d-flex gap-2">
            <button type="submit" name="edit_vault" class="btn btn-indigo">Save Changes</button>
            <a href="vaults.php" class="btn btn-outline-secondary">Cancel</a>
        </div>
    </form>
</div>
<?php endif; ?>

<!-- Create Vault Modal -->
<div class="modal fade" id="createVaultModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h5 class="modal-title"><i class="bi bi-plus-circle me-2"></i>New Vault</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form method="POST">
                <?= CSRF::field() ?>
                <div class="modal-body">
                    <div class="mb-3">
                        <label class="form-label">Name <span class="text-danger">*</span></label>
                        <input type="text" name="name" class="form-control" placeholder="e.g. Personal, Work, DevOps" required autofocus>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Description <span class="text-secondary">(optional)</span></label>
                        <input type="text" name="description" class="form-control" placeholder="What's this vault for?">
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Color</label>
                        <div class="d-flex gap-2 flex-wrap" id="colorPicker">
                            <?php foreach ($colors as $i => $c): ?>
                            <label class="d-flex align-items-center">
                                <input type="radio" name="color" value="<?= $c ?>" class="d-none color-radio"
                                       <?= $i === 0 ? 'checked' : '' ?>>
                                <span class="color-dot d-block rounded-circle" style="width:28px;height:28px;background:<?= $c ?>;cursor:pointer;
                                      border:3px solid <?= $i === 0 ? '#fff' : 'transparent' ?>;
                                      box-shadow:0 0 0 2px <?= $i === 0 ? $c : 'transparent' ?>"></span>
                            </label>
                            <?php endforeach; ?>
                        </div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" name="create_vault" class="btn btn-indigo">
                        <i class="bi bi-plus-lg me-1"></i>Create Vault
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
// Color picker interactivity
document.querySelectorAll('.color-radio').forEach(radio => {
    radio.addEventListener('change', function() {
        document.querySelectorAll('.color-dot').forEach(d => {
            d.style.border = '3px solid transparent';
            d.style.boxShadow = '0 0 0 2px transparent';
        });
        const dot = this.nextElementSibling;
        dot.style.border = '3px solid #fff';
        dot.style.boxShadow = '0 0 0 2px ' + this.value;
    });
});
<?php if ($action === 'create'): ?>
document.addEventListener('DOMContentLoaded', () => {
    new bootstrap.Modal(document.getElementById('createVaultModal')).show();
});
<?php endif; ?>
</script>

<?php pageFooter(); ?>
