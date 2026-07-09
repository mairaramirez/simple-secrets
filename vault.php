<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/layout.php';
Auth::require();

$userId  = Auth::id();
$vaultId = (int)($_GET['id'] ?? 0);
$search  = trim($_GET['q'] ?? '');
$typeFilter = $_GET['type'] ?? '';

if (!$vaultId) redirect('vaults.php');

$vault = Database::fetch('SELECT v.*, u.username as owner_name FROM vaults v INNER JOIN users u ON u.id = v.owner_id WHERE v.id = ?', [$vaultId]);
if (!$vault) { flash('error', 'Vault not found.'); redirect('vaults.php'); }

$myPermission = getUserVaultPermission($userId, $vaultId);
if ($myPermission === 'none') { flash('error', 'Access denied.'); redirect('vaults.php'); }

$canWrite = in_array($myPermission, ['write', 'admin']);
$isOwner  = (int)$vault['owner_id'] === $userId;

// Build secrets query
$now     = date('Y-m-d H:i:s');
$params  = [$vaultId];
$where   = ['s.vault_id = ?'];

$where[] = '(s.expires_at IS NULL OR s.expires_at > ?)';
$params[] = $now;

if ($search) {
    $where[]  = '(s.name LIKE ? OR s.username LIKE ? OR s.url LIKE ?)';
    $like = '%' . $search . '%';
    $params[] = $like;
    $params[] = $like;
    $params[] = $like;
}
if ($typeFilter && in_array($typeFilter, ['password','note','env','ssh','api_key','credit_card'])) {
    $where[]  = 's.type = ?';
    $params[] = $typeFilter;
}

$whereSql = implode(' AND ', $where);
$secrets  = Database::fetchAll(
    "SELECT s.*, u.username as creator FROM secrets s
     LEFT JOIN users u ON u.id = s.created_by
     WHERE $whereSql ORDER BY s.updated_at DESC",
    $params
);

$types = Database::fetchAll(
    'SELECT type, COUNT(*) as cnt FROM secrets WHERE vault_id = ? AND (expires_at IS NULL OR expires_at > ?) GROUP BY type ORDER BY cnt DESC',
    [$vaultId, $now]
);

$memberCount = (int)(Database::fetch('SELECT COUNT(*) as c FROM vault_members WHERE vault_id = ?', [$vaultId])['c'] ?? 0);

pageHeader(e($vault['name']), 'vaults');
?>

<?= renderFlashes() ?>

<!-- Vault header -->
<div class="d-flex flex-wrap align-items-center gap-3 mb-4">
    <div class="vault-icon" style="background:<?= e($vault['color']) ?>22;color:<?= e($vault['color']) ?>;width:56px;height:56px;font-size:1.75rem;border-radius:.75rem">
        <i class="bi bi-safe2-fill"></i>
    </div>
    <div class="flex-grow-1">
        <div class="d-flex align-items-center gap-2 flex-wrap">
            <h4 class="mb-0 fw-bold"><?= e($vault['name']) ?></h4>
            <span class="badge bg-secondary text-uppercase" style="font-size:.6rem"><?= e($myPermission) ?></span>
        </div>
        <div class="text-secondary small">
            <?php if ($vault['description']): ?>
            <span class="me-3"><?= e($vault['description']) ?></span>
            <?php endif; ?>
            <span class="me-3"><i class="bi bi-lock me-1"></i><?= count($secrets) ?> secret<?= count($secrets) != 1 ? 's' : '' ?></span>
            <span><i class="bi bi-people me-1"></i><?= $memberCount + 1 ?> member<?= ($memberCount + 1) != 1 ? 's' : '' ?></span>
        </div>
    </div>
    <div class="d-flex gap-2">
        <?php if ($canWrite): ?>
        <a href="secret.php?vault_id=<?= $vaultId ?>" class="btn btn-indigo">
            <i class="bi bi-plus-lg me-1"></i>Add Secret
        </a>
        <?php endif; ?>
        <?php if ($isOwner || $myPermission === 'admin'): ?>
        <div class="dropdown">
            <button class="btn btn-outline-secondary" data-bs-toggle="dropdown">
                <i class="bi bi-three-dots"></i>
            </button>
            <ul class="dropdown-menu dropdown-menu-end">
                <li><a class="dropdown-item" href="vaults.php?action=members&id=<?= $vaultId ?>">
                    <i class="bi bi-people me-2"></i>Manage Members</a></li>
                <li><a class="dropdown-item" href="vaults.php?action=edit&id=<?= $vaultId ?>">
                    <i class="bi bi-pencil me-2"></i>Edit Vault</a></li>
            </ul>
        </div>
        <?php endif; ?>
    </div>
</div>

<!-- Filters -->
<div class="d-flex flex-wrap gap-2 mb-3 align-items-center">
    <form class="d-flex gap-2 flex-grow-1" method="GET">
        <input type="hidden" name="id" value="<?= $vaultId ?>">
        <div class="input-group">
            <span class="input-group-text"><i class="bi bi-search"></i></span>
            <input type="text" name="q" class="form-control" placeholder="Search secrets…" value="<?= e($search) ?>">
        </div>
        <select name="type" class="form-select" style="max-width:160px" onchange="this.form.submit()">
            <option value="">All types</option>
            <?php foreach (['password','note','env','ssh','api_key','credit_card'] as $t): ?>
            <option value="<?= $t ?>" <?= $typeFilter === $t ? 'selected' : '' ?>>
                <?= secretTypeLabel($t) ?>
            </option>
            <?php endforeach; ?>
        </select>
        <button class="btn btn-outline-secondary" type="submit"><i class="bi bi-funnel"></i></button>
        <?php if ($search || $typeFilter): ?>
        <a href="vault.php?id=<?= $vaultId ?>" class="btn btn-outline-secondary"><i class="bi bi-x-lg"></i></a>
        <?php endif; ?>
    </form>
</div>

<!-- Type summary chips -->
<?php if (!empty($types) && !$typeFilter): ?>
<div class="d-flex flex-wrap gap-2 mb-3">
    <?php foreach ($types as $t): ?>
    <a href="?id=<?= $vaultId ?>&type=<?= e($t['type']) ?>" class="type-tag text-decoration-none">
        <i class="bi <?= secretTypeIcon($t['type']) ?>"></i>
        <?= secretTypeLabel($t['type']) ?>
        <span class="ms-1 text-secondary"><?= $t['cnt'] ?></span>
    </a>
    <?php endforeach; ?>
</div>
<?php endif; ?>

<!-- Secrets list -->
<?php if (empty($secrets)): ?>
<div class="ss-card text-center py-5 mt-2">
    <i class="bi bi-lock display-4 text-secondary d-block mb-3"></i>
    <?php if ($search || $typeFilter): ?>
    <h6 class="text-secondary">No results found</h6>
    <a href="vault.php?id=<?= $vaultId ?>" class="btn btn-outline-secondary mt-2">Clear filters</a>
    <?php else: ?>
    <h6 class="text-secondary">This vault is empty</h6>
    <?php if ($canWrite): ?>
    <a href="secret.php?vault_id=<?= $vaultId ?>" class="btn btn-indigo mt-2">
        <i class="bi bi-plus-lg me-1"></i>Add First Secret
    </a>
    <?php endif; ?>
    <?php endif; ?>
</div>
<?php else: ?>
<div>
    <?php foreach ($secrets as $s): ?>
    <div class="secret-row">
        <div class="secret-icon">
            <i class="bi <?= secretTypeIcon($s['type']) ?>"></i>
        </div>
        <div class="flex-grow-1 min-w-0">
            <div class="d-flex align-items-center gap-2 flex-wrap">
                <span class="fw-semibold"><?= e($s['name']) ?></span>
                <span class="type-tag">
                    <i class="bi <?= secretTypeIcon($s['type']) ?>"></i>
                    <?= secretTypeLabel($s['type']) ?>
                </span>
                <?php if ($s['is_temporary'] && $s['expires_at']): ?>
                <span class="badge bg-warning text-dark expiry-badge">
                    <i class="bi bi-clock me-1"></i>
                    Expires <span data-expiry="<?= strtotime($s['expires_at']) ?>"></span>
                </span>
                <?php endif; ?>
            </div>
            <div class="text-secondary small mt-1">
                <?php if ($s['username']): ?>
                <span class="me-3"><i class="bi bi-person me-1"></i><?= e($s['username']) ?></span>
                <?php endif; ?>
                <?php if ($s['url']): ?>
                <a href="<?= e($s['url']) ?>" target="_blank" rel="noopener" class="me-3 text-secondary">
                    <i class="bi bi-link-45deg me-1"></i><?= e(parse_url($s['url'], PHP_URL_HOST) ?: $s['url']) ?>
                </a>
                <?php endif; ?>
                <span><i class="bi bi-clock me-1"></i><?= timeAgo($s['updated_at']) ?></span>
                <span class="ms-2 text-secondary">by <?= e($s['creator'] ?? '—') ?></span>
            </div>
        </div>
        <div class="d-flex gap-1 flex-shrink-0">
            <a href="secret.php?id=<?= $s['id'] ?>" class="btn btn-sm btn-outline-secondary" title="View">
                <i class="bi bi-eye"></i>
            </a>
            <?php if ($canWrite): ?>
            <a href="secret.php?id=<?= $s['id'] ?>&edit=1" class="btn btn-sm btn-outline-secondary" title="Edit">
                <i class="bi bi-pencil"></i>
            </a>
            <?php endif; ?>
            <a href="share.php?secret_id=<?= $s['id'] ?>" class="btn btn-sm btn-outline-secondary" title="Share">
                <i class="bi bi-share"></i>
            </a>
        </div>
    </div>
    <?php endforeach; ?>
</div>
<?php endif; ?>

<?php pageFooter(); ?>
