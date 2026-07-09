<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/layout.php';
Auth::require();

$userId   = Auth::id();
$secretId = (int)($_GET['id'] ?? 0);
$vaultId  = (int)($_GET['vault_id'] ?? 0);
$editMode = isset($_GET['edit']) || isset($_POST['save_secret']);
$errors   = [];

// ── LOAD existing secret ──────────────────────────────────────────────────────
$secret      = null;
$decrypted   = '';
$vault       = null;
$myPermission = 'none';

if ($secretId) {
    $secret = Database::fetch(
        'SELECT s.*, v.name as vault_name, v.color as vault_color, v.owner_id as vault_owner
         FROM secrets s INNER JOIN vaults v ON v.id = s.vault_id WHERE s.id = ?',
        [$secretId]
    );
    if (!$secret) { flash('error', 'Secret not found.'); redirect('dashboard.php'); }

    // Check if expired
    if ($secret['expires_at'] && strtotime($secret['expires_at']) < time()) {
        flash('warning', 'This temporary secret has expired.');
        redirect('vault.php?id=' . $secret['vault_id']);
    }

    $myPermission = getUserVaultPermission($userId, (int)$secret['vault_id']);
    if ($myPermission === 'none') {
        flash('error', 'Access denied.');
        redirect('dashboard.php');
    }

    $vaultId = (int)$secret['vault_id'];
    $vault   = Database::fetch('SELECT * FROM vaults WHERE id = ?', [$vaultId]);

    try {
        $decrypted = Crypto::decrypt($secret['encrypted_value']);
    } catch (Throwable $e) {
        $decrypted = '[decryption error]';
    }

} elseif ($vaultId) {
    $vault = Database::fetch('SELECT * FROM vaults WHERE id = ?', [$vaultId]);
    if (!$vault) { flash('error', 'Vault not found.'); redirect('vaults.php'); }
    $myPermission = getUserVaultPermission($userId, $vaultId);
}

$canWrite = in_array($myPermission, ['write', 'admin']);

// ── DELETE ────────────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_secret'])) {
    CSRF::verify();
    $sid = (int)$_POST['secret_id'];
    $sec = Database::fetch('SELECT vault_id FROM secrets WHERE id = ?', [$sid]);
    if ($sec && userCanAccessVault($userId, (int)$sec['vault_id'], 'write')) {
        Database::query('DELETE FROM secrets WHERE id = ?', [$sid]);
        Database::query('DELETE FROM shared_links WHERE secret_id = ?', [$sid]);
        Auth::audit($userId, 'delete_secret', 'secret', $sid);
        flash('success', 'Secret deleted.');
        redirect('vault.php?id=' . $sec['vault_id']);
    }
    flash('error', 'Access denied.');
    redirect('dashboard.php');
}

// ── SAVE (create / update) ────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['save_secret'])) {
    CSRF::verify();

    $name        = trim($_POST['name'] ?? '');
    $type        = $_POST['type'] ?? 'password';
    $value       = $_POST['secret_value'] ?? '';
    $username    = trim($_POST['username'] ?? '');
    $url         = trim($_POST['url'] ?? '');
    $notes       = trim($_POST['notes'] ?? '');
    $isTemp      = (int)($_POST['is_temporary'] ?? 0);
    $expiresHours= (int)($_POST['expires_hours'] ?? 0);
    $expiresAt   = null;
    $targetVault = (int)($_POST['vault_id'] ?? $vaultId);

    if (!in_array($type, ['password','note','env','ssh','api_key','credit_card'])) $type = 'password';

    if (strlen($name) < 1 || strlen($name) > 255) {
        $errors[] = 'Name is required (max 255 chars).';
    }
    if (strlen($value) < 1) {
        $errors[] = 'Secret value cannot be empty.';
    }
    if ($isTemp && $expiresHours < 1) {
        $errors[] = 'Please specify an expiry duration for temporary secrets.';
    }
    if ($url && !filter_var($url, FILTER_VALIDATE_URL)) {
        $errors[] = 'Invalid URL format.';
    }

    if (!$secretId && !userCanAccessVault($userId, $targetVault, 'write')) {
        $errors[] = 'You do not have write access to this vault.';
    }
    if ($secretId && !userCanAccessVault($userId, (int)$secret['vault_id'], 'write')) {
        $errors[] = 'You do not have write access to this vault.';
    }

    if (empty($errors)) {
        if ($isTemp && $expiresHours > 0) {
            $expiresAt = date('Y-m-d H:i:s', strtotime("+{$expiresHours} hours"));
        }

        $encrypted = Crypto::encrypt($value);
        $now       = date('Y-m-d H:i:s');

        if ($secretId) {
            Database::query(
                'UPDATE secrets SET name=?, type=?, encrypted_value=?, username=?, url=?, notes=?,
                 is_temporary=?, expires_at=?, updated_by=?, updated_at=? WHERE id=?',
                [$name, $type, $encrypted, $username ?: null, $url ?: null, $notes ?: null,
                 $isTemp, $expiresAt, $userId, $now, $secretId]
            );
            Auth::audit($userId, 'update_secret', 'secret', $secretId);
            flash('success', 'Secret updated.');
            redirect('secret.php?id=' . $secretId);
        } else {
            $newId = Database::insert(
                'INSERT INTO secrets (vault_id, name, type, encrypted_value, username, url, notes,
                 is_temporary, expires_at, created_by, updated_by, created_at, updated_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                [$targetVault, $name, $type, $encrypted, $username ?: null, $url ?: null, $notes ?: null,
                 $isTemp, $expiresAt, $userId, $userId, $now, $now]
            );
            // Update vault timestamp
            Database::query('UPDATE vaults SET updated_at=? WHERE id=?', [$now, $targetVault]);
            Auth::audit($userId, 'create_secret', 'secret', (int)$newId);
            flash('success', 'Secret created.');
            redirect('secret.php?id=' . $newId);
        }
    }
    $editMode = true;
}

// Get user vaults for vault selector (when creating new)
$userVaults = [];
if (!$secretId) {
    $userVaults = Database::fetchAll(
        'SELECT v.id, v.name FROM vaults v
         LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
         WHERE (v.owner_id = ? OR vm.permission IN ("write","admin"))
         ORDER BY v.name',
        [$userId, $userId]
    );
}

// Active shares for this secret
$activeShares = [];
if ($secretId) {
    $activeShares = Database::fetchAll(
        'SELECT * FROM shared_links WHERE secret_id = ? ORDER BY created_at DESC',
        [$secretId]
    );
}

$isCreate = !$secretId;
$pageTitle = $isCreate ? 'Add Secret' : ($editMode ? 'Edit Secret' : e($secret['name']));
pageHeader($pageTitle, 'vaults');
?>

<?= renderFlashes() ?>

<!-- Breadcrumb -->
<nav aria-label="breadcrumb" class="mb-3">
    <ol class="breadcrumb">
        <li class="breadcrumb-item"><a href="vaults.php" class="text-secondary">Vaults</a></li>
        <?php if ($vault): ?>
        <li class="breadcrumb-item">
            <a href="vault.php?id=<?= $vault['id'] ?>" class="text-secondary"><?= e($vault['name']) ?></a>
        </li>
        <?php endif; ?>
        <li class="breadcrumb-item active"><?= $pageTitle ?></li>
    </ol>
</nav>

<?php if (!empty($errors)): ?>
<div class="alert alert-danger mb-4">
    <?php foreach ($errors as $err): ?><div><i class="bi bi-x-circle me-1"></i><?= e($err) ?></div><?php endforeach; ?>
</div>
<?php endif; ?>

<?php if ($isCreate || $editMode): ?>
<!-- ── CREATE / EDIT FORM ──────────────────────────────────────────────────── -->
<div class="row justify-content-center">
<div class="col-lg-7">
<div class="ss-card">
    <h5 class="fw-semibold mb-4">
        <i class="bi bi-<?= $isCreate ? 'plus-circle' : 'pencil' ?> me-2 text-indigo"></i>
        <?= $isCreate ? 'New Secret' : 'Edit Secret' ?>
    </h5>

    <form method="POST" autocomplete="off">
        <?= CSRF::field() ?>
        <?php if ($secretId): ?>
        <input type="hidden" name="secret_id" value="<?= $secretId ?>">
        <?php else: ?>
        <input type="hidden" name="vault_id" value="<?= $vaultId ?>">
        <?php endif; ?>

        <!-- Vault selector (create only) -->
        <?php if ($isCreate && count($userVaults) > 1): ?>
        <div class="mb-3">
            <label class="form-label">Vault</label>
            <select name="vault_id" class="form-select">
                <?php foreach ($userVaults as $v): ?>
                <option value="<?= $v['id'] ?>" <?= $v['id'] == $vaultId ? 'selected' : '' ?>><?= e($v['name']) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <?php endif; ?>

        <div class="row g-3 mb-3">
            <div class="col-md-7">
                <label class="form-label">Name <span class="text-danger">*</span></label>
                <input type="text" name="name" class="form-control" placeholder="e.g. GitHub Account"
                       value="<?= e($_POST['name'] ?? $secret['name'] ?? '') ?>" required autofocus>
            </div>
            <div class="col-md-5">
                <label class="form-label">Type</label>
                <select name="type" class="form-select" id="secretType" onchange="updateFields()">
                    <?php foreach (['password','note','env','ssh','api_key','credit_card'] as $t): ?>
                    <option value="<?= $t ?>" <?= ($_POST['type'] ?? $secret['type'] ?? 'password') === $t ? 'selected' : '' ?>>
                        <?= secretTypeLabel($t) ?>
                    </option>
                    <?php endforeach; ?>
                </select>
            </div>
        </div>

        <!-- Secret value -->
        <div class="mb-3">
            <div class="d-flex justify-content-between align-items-center mb-1">
                <label class="form-label mb-0">Secret Value <span class="text-danger">*</span></label>
                <div class="d-flex gap-2" id="pwdTools">
                    <select id="pwdLength" class="form-select form-select-sm" style="width:80px">
                        <?php foreach ([16,20,24,32] as $l): ?>
                        <option value="<?= $l ?>" <?= $l === 20 ? 'selected' : '' ?>><?= $l ?> chars</option>
                        <?php endforeach; ?>
                    </select>
                    <button type="button" id="generatePassword" class="btn btn-sm btn-outline-secondary">
                        <i class="bi bi-shuffle me-1"></i>Generate
                    </button>
                </div>
            </div>
            <div class="input-group">
                <textarea name="secret_value" id="secret_value" class="form-control font-monospace"
                          rows="3" required placeholder="Paste or generate your secret here"><?= e($_POST['secret_value'] ?? ($editMode && $secretId ? $decrypted : '')) ?></textarea>
            </div>
            <div class="mt-1">
                <div class="bg-secondary rounded" style="height:4px">
                    <div id="strengthBar" class="strength-bar" style="width:0"></div>
                </div>
                <small id="strengthLabel" class="text-secondary"></small>
            </div>
        </div>

        <!-- Username & URL (for password/api_key) -->
        <div id="fieldsPasswordLike">
            <div class="row g-3 mb-3">
                <div class="col-md-6">
                    <label class="form-label">Username / Email</label>
                    <input type="text" name="username" class="form-control"
                           value="<?= e($_POST['username'] ?? $secret['username'] ?? '') ?>"
                           placeholder="account@example.com">
                </div>
                <div class="col-md-6">
                    <label class="form-label">URL</label>
                    <input type="url" name="url" class="form-control"
                           value="<?= e($_POST['url'] ?? $secret['url'] ?? '') ?>"
                           placeholder="https://example.com">
                </div>
            </div>
        </div>

        <!-- Notes -->
        <div class="mb-3">
            <label class="form-label">Notes <span class="text-secondary">(optional, also encrypted)</span></label>
            <textarea name="notes" class="form-control" rows="3"
                      placeholder="Any additional info…"><?= e($_POST['notes'] ?? $secret['notes'] ?? '') ?></textarea>
        </div>

        <!-- Temporary secret -->
        <div class="mb-4">
            <div class="form-check form-switch mb-2">
                <input class="form-check-input" type="checkbox" id="isTemporary" name="is_temporary" value="1"
                       <?= (!empty($_POST['is_temporary']) || (!empty($secret['is_temporary']))) ? 'checked' : '' ?>
                       onchange="document.getElementById('expiryFields').style.display=this.checked?'':'none'">
                <label class="form-check-label" for="isTemporary">
                    <i class="bi bi-clock me-1"></i>Temporary secret (auto-expire)
                </label>
            </div>
            <div id="expiryFields" style="display:<?= (!empty($_POST['is_temporary']) || (!empty($secret['is_temporary']))) ? '' : 'none' ?>">
                <div class="input-group" style="max-width:280px">
                    <span class="input-group-text">Expires in</span>
                    <input type="number" name="expires_hours" class="form-control" min="1" max="8760"
                           value="<?= e($_POST['expires_hours'] ?? 24) ?>">
                    <span class="input-group-text">hours</span>
                </div>
                <?php if ($secret['expires_at'] ?? null): ?>
                <small class="text-warning d-block mt-1">
                    <i class="bi bi-clock me-1"></i>Current expiry: <?= date('Y-m-d H:i', strtotime($secret['expires_at'])) ?> UTC
                </small>
                <?php endif; ?>
            </div>
        </div>

        <div class="d-flex gap-2">
            <button type="submit" name="save_secret" class="btn btn-indigo">
                <i class="bi bi-save me-1"></i><?= $isCreate ? 'Create Secret' : 'Save Changes' ?>
            </button>
            <?php if ($secretId): ?>
            <a href="secret.php?id=<?= $secretId ?>" class="btn btn-outline-secondary">Cancel</a>
            <?php elseif ($vaultId): ?>
            <a href="vault.php?id=<?= $vaultId ?>" class="btn btn-outline-secondary">Cancel</a>
            <?php else: ?>
            <a href="dashboard.php" class="btn btn-outline-secondary">Cancel</a>
            <?php endif; ?>
        </div>
    </form>
</div>
</div>
</div>

<script>
function updateFields() {
    const type = document.getElementById('secretType').value;
    const pwFields = document.getElementById('fieldsPasswordLike');
    const pwTools  = document.getElementById('pwdTools');
    pwFields.style.display = ['password','api_key','ssh'].includes(type) ? '' : 'none';
    pwTools.style.display  = ['password','api_key'].includes(type) ? '' : 'none';
    // Change textarea label based on type
    const ta = document.getElementById('secret_value');
    const labels = {password:'Password',note:'Secure Note',env:'Environment Variable(s)',ssh:'SSH Private Key',api_key:'API Key / Token',credit_card:'Card Details'};
    ta.placeholder = 'Enter your ' + (labels[type] || 'secret') + ' here';
}
document.addEventListener('DOMContentLoaded', updateFields);

// Sync strength bar with textarea
const sv = document.getElementById('secret_value');
const sb = document.getElementById('strengthBar');
const sl = document.getElementById('strengthLabel');
if (sv && sb) {
    sv.addEventListener('input', function () {
        const val = this.value;
        let score = 0;
        if (val.length >= 8)  score++;
        if (val.length >= 12) score++;
        if (/[A-Z]/.test(val)) score++;
        if (/[0-9]/.test(val)) score++;
        if (/[^A-Za-z0-9]/.test(val)) score++;
        const colors = ['#f87171','#fb923c','#fbbf24','#34d399','#6366f1'];
        const labels = ['Very Weak','Weak','Fair','Strong','Very Strong'];
        sb.style.width = (score/5*100) + '%';
        sb.style.background = colors[score-1] || '#334155';
        if (sl) sl.textContent = score > 0 ? labels[score-1] : '';
    });
}
</script>

<?php else: ?>
<!-- ── VIEW MODE ───────────────────────────────────────────────────────────── -->
<div class="row g-4">
<div class="col-lg-7">
<div class="ss-card">
    <div class="d-flex justify-content-between align-items-start mb-3">
        <div class="d-flex align-items-center gap-3">
            <div class="secret-icon" style="width:48px;height:48px;font-size:1.4rem;border-radius:.625rem">
                <i class="bi <?= secretTypeIcon($secret['type']) ?>"></i>
            </div>
            <div>
                <h5 class="mb-0 fw-bold"><?= e($secret['name']) ?></h5>
                <span class="type-tag mt-1">
                    <i class="bi <?= secretTypeIcon($secret['type']) ?>"></i>
                    <?= secretTypeLabel($secret['type']) ?>
                </span>
            </div>
        </div>
        <div class="d-flex gap-2">
            <?php if ($canWrite): ?>
            <a href="secret.php?id=<?= $secretId ?>&edit=1" class="btn btn-sm btn-outline-secondary">
                <i class="bi bi-pencil me-1"></i>Edit
            </a>
            <?php endif; ?>
            <a href="share.php?secret_id=<?= $secretId ?>" class="btn btn-sm btn-outline-secondary">
                <i class="bi bi-share me-1"></i>Share
            </a>
            <?php if ($canWrite): ?>
            <div class="dropdown">
                <button class="btn btn-sm btn-outline-secondary" data-bs-toggle="dropdown"><i class="bi bi-three-dots"></i></button>
                <ul class="dropdown-menu dropdown-menu-end">
                    <li>
                        <form method="POST" data-confirm="Permanently delete this secret?">
                            <?= CSRF::field() ?>
                            <input type="hidden" name="secret_id" value="<?= $secretId ?>">
                            <button type="submit" name="delete_secret" class="dropdown-item text-danger">
                                <i class="bi bi-trash me-2"></i>Delete
                            </button>
                        </form>
                    </li>
                </ul>
            </div>
            <?php endif; ?>
        </div>
    </div>

    <?php if ($secret['is_temporary'] && $secret['expires_at']): ?>
    <div class="alert alert-warning py-2 mb-3">
        <i class="bi bi-clock me-1"></i>
        <strong>Temporary secret</strong> — expires
        <span data-expiry="<?= strtotime($secret['expires_at']) ?>"></span>
        (<?= date('Y-m-d H:i', strtotime($secret['expires_at'])) ?> UTC)
    </div>
    <?php endif; ?>

    <!-- The actual secret value -->
    <div class="mb-4">
        <label class="form-label text-secondary small text-uppercase fw-semibold" style="letter-spacing:.05em">Secret Value</label>
        <div class="ss-card-sm d-flex align-items-center gap-2">
            <code id="secretVal" class="flex-grow-1 text-break font-monospace"
                  data-value="<?= e($decrypted) ?>"
                  data-masked="<?= e(str_repeat('•', min(strlen($decrypted), 32))) ?>"
                  data-visible="0">
                <?= str_repeat('•', min(strlen($decrypted), 32)) ?>
            </code>
            <div class="d-flex gap-1 flex-shrink-0">
                <button class="btn btn-sm btn-outline-secondary" data-reveal="secretVal" title="Show/hide">
                    <i class="bi bi-eye"></i>
                </button>
                <button class="btn btn-sm btn-outline-secondary btn-copy" data-copy="<?= e($decrypted) ?>" title="Copy">
                    <i class="bi bi-clipboard me-1"></i>Copy
                </button>
            </div>
        </div>
    </div>

    <?php if ($secret['username']): ?>
    <div class="mb-3">
        <label class="form-label text-secondary small text-uppercase fw-semibold" style="letter-spacing:.05em">Username / Email</label>
        <div class="ss-card-sm d-flex align-items-center gap-2">
            <span class="flex-grow-1"><?= e($secret['username']) ?></span>
            <button class="btn btn-sm btn-outline-secondary btn-copy" data-copy="<?= e($secret['username']) ?>">
                <i class="bi bi-clipboard"></i>
            </button>
        </div>
    </div>
    <?php endif; ?>

    <?php if ($secret['url']): ?>
    <div class="mb-3">
        <label class="form-label text-secondary small text-uppercase fw-semibold" style="letter-spacing:.05em">URL</label>
        <div class="ss-card-sm d-flex align-items-center gap-2">
            <a href="<?= e($secret['url']) ?>" target="_blank" rel="noopener" class="flex-grow-1 text-truncate">
                <?= e($secret['url']) ?>
            </a>
            <button class="btn btn-sm btn-outline-secondary btn-copy" data-copy="<?= e($secret['url']) ?>">
                <i class="bi bi-clipboard"></i>
            </button>
        </div>
    </div>
    <?php endif; ?>

    <?php if ($secret['notes']): ?>
    <div class="mb-3">
        <label class="form-label text-secondary small text-uppercase fw-semibold" style="letter-spacing:.05em">Notes</label>
        <div class="ss-card-sm">
            <pre class="mb-0" style="white-space:pre-wrap;font-size:.9rem;color:var(--ss-text)"><?= e($secret['notes']) ?></pre>
        </div>
    </div>
    <?php endif; ?>

    <hr style="border-color:var(--ss-border)">
    <div class="d-flex gap-4 text-secondary small">
        <span><i class="bi bi-calendar me-1"></i>Created <?= date('M j, Y', strtotime($secret['created_at'])) ?></span>
        <span><i class="bi bi-clock me-1"></i>Updated <?= timeAgo($secret['updated_at']) ?></span>
        <span><i class="bi bi-safe2 me-1"></i><a href="vault.php?id=<?= $vaultId ?>" class="text-secondary"><?= e($secret['vault_name']) ?></a></span>
    </div>
</div>
</div>

<!-- Active shares -->
<div class="col-lg-5">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <h6 class="fw-semibold mb-0"><i class="bi bi-share me-2 text-indigo"></i>Shared Links</h6>
        <a href="share.php?secret_id=<?= $secretId ?>" class="btn btn-sm btn-indigo">
            <i class="bi bi-plus-lg me-1"></i>New Link
        </a>
    </div>
    <?php if (empty($activeShares)): ?>
    <div class="ss-card text-center py-4 text-secondary">
        <i class="bi bi-share d-block display-6 mb-2"></i>
        <small>No share links yet</small>
    </div>
    <?php else: ?>
    <?php foreach ($activeShares as $sl): ?>
    <?php
        $isExpired   = $sl['expires_at'] && strtotime($sl['expires_at']) < time();
        $isMaxed     = $sl['max_views'] && $sl['view_count'] >= $sl['max_views'];
        $isActive    = !$isExpired && !$isMaxed;
        $shareUrl    = appUrl() . '/shared.php?t=' . $sl['token'];
    ?>
    <div class="ss-card-sm mb-2">
        <div class="d-flex justify-content-between align-items-start gap-2">
            <div class="flex-grow-1 min-w-0">
                <div class="d-flex align-items-center gap-2 mb-1">
                    <span class="badge <?= $isActive ? 'bg-success' : 'bg-secondary' ?>">
                        <?= $isActive ? 'Active' : 'Expired' ?>
                    </span>
                    <?php if ($sl['password_hash']): ?>
                    <span class="badge bg-warning text-dark"><i class="bi bi-lock-fill me-1"></i>Password</span>
                    <?php endif; ?>
                </div>
                <?php if ($sl['expires_at']): ?>
                <div class="text-secondary" style="font-size:.75rem">
                    <i class="bi bi-clock me-1"></i>
                    <?= $isExpired ? 'Expired' : 'Expires' ?> <?= date('M j H:i', strtotime($sl['expires_at'])) ?>
                </div>
                <?php endif; ?>
                <div class="text-secondary" style="font-size:.75rem">
                    <i class="bi bi-eye me-1"></i>
                    <?= $sl['view_count'] ?><?= $sl['max_views'] ? '/' . $sl['max_views'] : '' ?> views
                </div>
                <?php if ($isActive): ?>
                <div class="d-flex gap-1 mt-1">
                    <button class="btn btn-xs btn-outline-secondary btn-copy py-0 px-2"
                            data-copy="<?= e($shareUrl) ?>" style="font-size:.75rem">
                        <i class="bi bi-clipboard me-1"></i>Copy URL
                    </button>
                    <a href="<?= e($shareUrl) ?>" target="_blank" class="btn btn-xs btn-outline-secondary py-0 px-2" style="font-size:.75rem">
                        <i class="bi bi-box-arrow-up-right"></i>
                    </a>
                </div>
                <?php endif; ?>
            </div>
            <form method="POST" action="share.php" class="d-inline">
                <?= CSRF::field() ?>
                <input type="hidden" name="delete_link" value="<?= $sl['id'] ?>">
                <input type="hidden" name="secret_id" value="<?= $secretId ?>">
                <button type="submit" class="btn btn-sm btn-outline-danger" title="Delete link">
                    <i class="bi bi-trash"></i>
                </button>
            </form>
        </div>
    </div>
    <?php endforeach; ?>
    <?php endif; ?>
</div>
</div>

<?php endif; ?>

<?php pageFooter(); ?>
