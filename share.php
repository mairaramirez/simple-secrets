<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/layout.php';
Auth::require();

$userId   = Auth::id();
$secretId = (int)($_GET['secret_id'] ?? $_POST['secret_id'] ?? 0);
$errors   = [];

if (!$secretId) redirect('dashboard.php');

$secret = Database::fetch(
    'SELECT s.*, v.name as vault_name FROM secrets s INNER JOIN vaults v ON v.id = s.vault_id WHERE s.id = ?',
    [$secretId]
);
if (!$secret) { flash('error', 'Secret not found.'); redirect('dashboard.php'); }

$myPermission = getUserVaultPermission($userId, (int)$secret['vault_id']);
if ($myPermission === 'none') { flash('error', 'Access denied.'); redirect('dashboard.php'); }

// ── DELETE share link ─────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_link'])) {
    CSRF::verify();
    $linkId = (int)$_POST['delete_link'];
    $link   = Database::fetch('SELECT * FROM shared_links WHERE id = ?', [$linkId]);
    if ($link && ($link['created_by'] == $userId || Auth::isAdmin())) {
        Database::query('DELETE FROM shared_links WHERE id = ?', [$linkId]);
        Auth::audit($userId, 'delete_share_link', 'shared_link', $linkId);
        flash('success', 'Share link deleted.');
    }
    redirect('secret.php?id=' . $secretId);
}

// ── CREATE share link ─────────────────────────────────────────────────────────
$newLink = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['create_link'])) {
    CSRF::verify();

    $config    = require __DIR__ . '/config/app.php';
    $expiresH  = (int)($_POST['expires_hours'] ?? $config['share_default_ttl'] ?? 24);
    $maxViews  = (int)($_POST['max_views'] ?? 0);
    $password  = $_POST['link_password'] ?? '';
    $usePass   = !empty($password);

    if ($expiresH < 1 || $expiresH > 8760) {
        $errors[] = 'Expiry must be between 1 and 8760 hours.';
    }
    if ($maxViews < 0 || $maxViews > 9999) {
        $errors[] = 'Max views must be between 0 (unlimited) and 9999.';
    }
    if ($usePass && strlen($password) < 4) {
        $errors[] = 'Link password must be at least 4 characters.';
    }

    if (empty($errors)) {
        $token     = Crypto::token(32);
        $expiresAt = date('Y-m-d H:i:s', strtotime("+{$expiresH} hours"));
        $passHash  = $usePass ? password_hash($password, PASSWORD_BCRYPT) : null;

        $linkId = Database::insert(
            'INSERT INTO shared_links (secret_id, token, password_hash, expires_at, max_views, view_count, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, 0, ?, ?)',
            [$secretId, $token, $passHash, $expiresAt, $maxViews ?: null, $userId, date('Y-m-d H:i:s')]
        );
        Auth::audit($userId, 'create_share_link', 'secret', $secretId, ['link_id' => $linkId]);

        $newLink = appUrl() . '/shared.php?t=' . $token;
        flash('success', 'Share link created!');
    }
}

// Active links for this secret
$links = Database::fetchAll(
    'SELECT sl.*, u.username as creator FROM shared_links sl
     LEFT JOIN users u ON u.id = sl.created_by
     WHERE sl.secret_id = ? ORDER BY sl.created_at DESC',
    [$secretId]
);

$config = require __DIR__ . '/config/app.php';
pageHeader('Share Secret', 'vaults');
?>

<?= renderFlashes() ?>

<div class="row justify-content-center">
<div class="col-lg-8">

<nav aria-label="breadcrumb" class="mb-3">
    <ol class="breadcrumb">
        <li class="breadcrumb-item"><a href="vaults.php" class="text-secondary">Vaults</a></li>
        <li class="breadcrumb-item"><a href="vault.php?id=<?= $secret['vault_id'] ?>" class="text-secondary"><?= e($secret['vault_name']) ?></a></li>
        <li class="breadcrumb-item"><a href="secret.php?id=<?= $secretId ?>" class="text-secondary"><?= e($secret['name']) ?></a></li>
        <li class="breadcrumb-item active">Share</li>
    </ol>
</nav>

<!-- New share link created -->
<?php if ($newLink): ?>
<div class="ss-card mb-4" style="border-color:#34d399">
    <div class="d-flex align-items-center gap-3 mb-3">
        <div class="secret-icon" style="background:rgba(52,211,153,.15);color:#34d399;width:44px;height:44px;font-size:1.3rem">
            <i class="bi bi-check-lg"></i>
        </div>
        <div>
            <h6 class="mb-0 fw-semibold">Link created successfully</h6>
            <small class="text-secondary">Share this URL — it can only be accessed by people who have it</small>
        </div>
    </div>
    <div class="input-group">
        <input type="text" class="form-control font-monospace" value="<?= e($newLink) ?>" readonly id="newLinkUrl">
        <button class="btn btn-indigo btn-copy" data-copy="<?= e($newLink) ?>">
            <i class="bi bi-clipboard me-1"></i>Copy Link
        </button>
    </div>
    <div class="mt-2">
        <a href="<?= e($newLink) ?>" target="_blank" class="btn btn-sm btn-outline-secondary">
            <i class="bi bi-box-arrow-up-right me-1"></i>Test Link
        </a>
    </div>
</div>
<?php endif; ?>

<?php if (!empty($errors)): ?>
<div class="alert alert-danger mb-4">
    <?php foreach ($errors as $e): ?><div><i class="bi bi-x-circle me-1"></i><?= e($e) ?></div><?php endforeach; ?>
</div>
<?php endif; ?>

<div class="row g-4">
<!-- Create form -->
<div class="col-md-5">
    <div class="ss-card">
        <h6 class="fw-semibold mb-3">
            <i class="bi bi-link-45deg me-2 text-indigo"></i>Create Share Link
        </h6>
        <p class="text-secondary small">
            Generate a time-limited, optionally password-protected link to share
            <strong><?= e($secret['name']) ?></strong>.
        </p>
        <form method="POST">
            <?= CSRF::field() ?>
            <input type="hidden" name="secret_id" value="<?= $secretId ?>">

            <div class="mb-3">
                <label class="form-label">Expires in</label>
                <div class="input-group">
                    <input type="number" name="expires_hours" class="form-control" value="<?= (int)($config['share_default_ttl'] ?? 24) ?>" min="1" max="8760">
                    <span class="input-group-text">hours</span>
                </div>
                <div class="form-text text-secondary">Max 8760h (1 year).</div>
            </div>

            <div class="mb-3">
                <label class="form-label">Max views <span class="text-secondary">(0 = unlimited)</span></label>
                <input type="number" name="max_views" class="form-control" value="1" min="0" max="9999">
                <div class="form-text text-secondary">Link auto-revokes after this many views.</div>
            </div>

            <div class="mb-4">
                <label class="form-label">Password protect <span class="text-secondary">(optional)</span></label>
                <div class="input-group">
                    <input type="text" name="link_password" class="form-control" placeholder="Leave blank for no password" autocomplete="off">
                    <button type="button" class="btn btn-outline-secondary" onclick="generateLinkPwd(this)">
                        <i class="bi bi-shuffle"></i>
                    </button>
                </div>
                <div class="form-text text-secondary">Recipient must enter this to view the secret.</div>
            </div>

            <div class="alert alert-warning py-2 small">
                <i class="bi bi-exclamation-triangle me-1"></i>
                Anyone with the link can view the secret during the active period.
            </div>

            <button type="submit" name="create_link" class="btn btn-indigo w-100">
                <i class="bi bi-link-45deg me-1"></i>Generate Link
            </button>
        </form>
    </div>
</div>

<!-- Existing links -->
<div class="col-md-7">
    <h6 class="fw-semibold mb-3"><i class="bi bi-list-ul me-2 text-indigo"></i>Existing Links</h6>
    <?php if (empty($links)): ?>
    <div class="ss-card text-center py-4 text-secondary">
        <i class="bi bi-link d-block display-6 mb-2"></i>
        <small>No active share links</small>
    </div>
    <?php else: ?>
    <?php foreach ($links as $link): ?>
    <?php
        $isExpired  = $link['expires_at'] && strtotime($link['expires_at']) < time();
        $isMaxed    = $link['max_views'] && $link['view_count'] >= $link['max_views'];
        $isActive   = !$isExpired && !$isMaxed;
        $linkUrl    = appUrl() . '/shared.php?t=' . $link['token'];
    ?>
    <div class="ss-card-sm mb-3">
        <div class="d-flex justify-content-between align-items-start gap-2">
            <div class="flex-grow-1 min-w-0">
                <div class="d-flex flex-wrap align-items-center gap-2 mb-1">
                    <span class="badge <?= $isActive ? 'bg-success' : 'bg-secondary' ?>">
                        <i class="bi bi-<?= $isActive ? 'check' : 'x' ?>-circle me-1"></i>
                        <?= $isActive ? 'Active' : ($isExpired ? 'Expired' : 'Used up') ?>
                    </span>
                    <?php if ($link['password_hash']): ?>
                    <span class="badge bg-warning text-dark">
                        <i class="bi bi-lock-fill me-1"></i>Password protected
                    </span>
                    <?php endif; ?>
                </div>

                <div class="text-secondary" style="font-size:.8rem">
                    <span class="me-3">
                        <i class="bi bi-clock me-1"></i>
                        <?= $isExpired ? 'Expired' : 'Expires' ?>
                        <?= $link['expires_at'] ? date('M j, Y H:i', strtotime($link['expires_at'])) : 'Never' ?> UTC
                    </span>
                    <span>
                        <i class="bi bi-eye me-1"></i>
                        <?= (int)$link['view_count'] ?><?= $link['max_views'] ? '/' . $link['max_views'] : '' ?> views
                    </span>
                </div>

                <div class="text-secondary" style="font-size:.75rem">
                    by <?= e($link['creator'] ?? 'unknown') ?>
                    · <?= timeAgo($link['created_at']) ?>
                </div>

                <?php if ($isActive): ?>
                <div class="input-group mt-2">
                    <input type="text" class="form-control form-control-sm font-monospace text-truncate"
                           value="<?= e($linkUrl) ?>" readonly>
                    <button class="btn btn-sm btn-outline-secondary btn-copy" data-copy="<?= e($linkUrl) ?>">
                        <i class="bi bi-clipboard"></i>
                    </button>
                    <a href="<?= e($linkUrl) ?>" target="_blank" class="btn btn-sm btn-outline-secondary">
                        <i class="bi bi-box-arrow-up-right"></i>
                    </a>
                </div>
                <?php endif; ?>
            </div>
            <form method="POST" data-confirm="Delete this share link?">
                <?= CSRF::field() ?>
                <input type="hidden" name="delete_link" value="<?= $link['id'] ?>">
                <input type="hidden" name="secret_id" value="<?= $secretId ?>">
                <button type="submit" class="btn btn-sm btn-outline-danger" title="Delete">
                    <i class="bi bi-trash"></i>
                </button>
            </form>
        </div>
    </div>
    <?php endforeach; ?>
    <?php endif; ?>
</div>
</div>

</div>
</div>

<script>
function generateLinkPwd(btn) {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const arr = new Uint8Array(12);
    crypto.getRandomValues(arr);
    let pwd = '';
    for (const b of arr) pwd += chars[b % chars.length];
    const input = btn.previousElementSibling;
    input.value = pwd;
    input.type = 'text';
    navigator.clipboard.writeText(pwd).catch(() => {});
}
</script>

<?php pageFooter(); ?>
