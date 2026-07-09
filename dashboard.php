<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/layout.php';
Auth::require();

$userId = Auth::id();
$isAdmin = Auth::isAdmin();

// Stats
$stats = [
    'vaults'  => 0,
    'secrets' => 0,
    'shared'  => 0,
    'expiring' => 0,
];

$now    = date('Y-m-d H:i:s');
$in24h  = date('Y-m-d H:i:s', strtotime('+24 hours'));

if ($isAdmin) {
    $row = Database::fetch('SELECT COUNT(*) as c FROM vaults');
    $stats['vaults'] = (int)($row['c'] ?? 0);
    $row = Database::fetch('SELECT COUNT(*) as c FROM secrets WHERE (expires_at IS NULL OR expires_at > ?)', [$now]);
    $stats['secrets'] = (int)($row['c'] ?? 0);
} else {
    $row = Database::fetch(
        'SELECT COUNT(*) as c FROM vaults v
         LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
         WHERE v.owner_id = ? OR vm.user_id = ?',
        [$userId, $userId, $userId]
    );
    $stats['vaults'] = (int)($row['c'] ?? 0);

    $row = Database::fetch(
        'SELECT COUNT(*) as c FROM secrets s
         INNER JOIN vaults v ON v.id = s.vault_id
         LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
         WHERE (v.owner_id = ? OR vm.user_id = ?)
         AND (s.expires_at IS NULL OR s.expires_at > ?)',
        [$userId, $userId, $userId, $now]
    );
    $stats['secrets'] = (int)($row['c'] ?? 0);
}

$row = Database::fetch(
    'SELECT COUNT(*) as c FROM shared_links WHERE created_by = ? AND (expires_at IS NULL OR expires_at > ?)',
    [$userId, $now]
);
$stats['shared'] = (int)($row['c'] ?? 0);

// Secrets expiring in next 24 hours
$row = Database::fetch(
    'SELECT COUNT(*) as c FROM secrets s
     INNER JOIN vaults v ON v.id = s.vault_id
     LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
     WHERE (v.owner_id = ? OR vm.user_id = ?)
     AND s.expires_at IS NOT NULL AND s.expires_at BETWEEN ? AND ?',
    [$userId, $userId, $userId, $now, $in24h]
);
$stats['expiring'] = (int)($row['c'] ?? 0);

// Recent secrets
$recentSecrets = Database::fetchAll(
    'SELECT s.*, v.name as vault_name, v.color as vault_color, u.username as creator
     FROM secrets s
     INNER JOIN vaults v ON v.id = s.vault_id
     LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
     LEFT JOIN users u ON u.id = s.created_by
     WHERE (v.owner_id = ? OR vm.user_id = ?)
     AND (s.expires_at IS NULL OR s.expires_at > ?)
     ORDER BY s.updated_at DESC LIMIT 8',
    [$userId, $userId, $userId, $now]
);

// My vaults
$myVaults = Database::fetchAll(
    'SELECT v.*, u.username as owner_name,
            (SELECT COUNT(*) FROM secrets s WHERE s.vault_id = v.id AND (s.expires_at IS NULL OR s.expires_at > ?)) as secret_count,
            COALESCE(vm.permission, CASE WHEN v.owner_id = ? THEN "admin" ELSE NULL END) as my_permission
     FROM vaults v
     LEFT JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = ?
     LEFT JOIN users u ON u.id = v.owner_id
     WHERE v.owner_id = ? OR vm.user_id = ?
     ORDER BY v.updated_at DESC LIMIT 6',
    [$now, $userId, $userId, $userId, $userId]
);

// Recent audit (admin only)
$recentAudit = [];
if ($isAdmin) {
    $recentAudit = Database::fetchAll(
        'SELECT al.*, u.username FROM audit_log al
         LEFT JOIN users u ON u.id = al.user_id
         ORDER BY al.created_at DESC LIMIT 10'
    );
}

pageHeader('Dashboard', 'dashboard');
?>

<?= renderFlashes() ?>

<div class="row g-3 mb-4">
    <div class="col-6 col-md-3">
        <div class="stat-card">
            <div class="text-secondary small mb-1"><i class="bi bi-safe2-fill me-1"></i>Vaults</div>
            <div class="stat-number text-indigo"><?= $stats['vaults'] ?></div>
        </div>
    </div>
    <div class="col-6 col-md-3">
        <div class="stat-card">
            <div class="text-secondary small mb-1"><i class="bi bi-lock-fill me-1"></i>Secrets</div>
            <div class="stat-number" style="color:var(--ss-cyan)"><?= $stats['secrets'] ?></div>
        </div>
    </div>
    <div class="col-6 col-md-3">
        <div class="stat-card">
            <div class="text-secondary small mb-1"><i class="bi bi-share-fill me-1"></i>Active Links</div>
            <div class="stat-number" style="color:var(--ss-green)"><?= $stats['shared'] ?></div>
        </div>
    </div>
    <div class="col-6 col-md-3">
        <div class="stat-card">
            <div class="text-secondary small mb-1"><i class="bi bi-alarm-fill me-1"></i>Expiring Soon</div>
            <div class="stat-number <?= $stats['expiring'] > 0 ? 'text-warning' : 'text-secondary' ?>">
                <?= $stats['expiring'] ?>
            </div>
        </div>
    </div>
</div>

<div class="row g-4">
    <!-- My Vaults -->
    <div class="col-lg-8">
        <div class="d-flex justify-content-between align-items-center mb-3">
            <h5 class="mb-0 fw-semibold"><i class="bi bi-safe2-fill me-2 text-indigo"></i>My Vaults</h5>
            <a href="vaults.php" class="btn btn-sm btn-outline-secondary">View all</a>
        </div>
        <?php if (empty($myVaults)): ?>
        <div class="ss-card text-center py-5">
            <i class="bi bi-safe2 display-4 text-secondary d-block mb-3"></i>
            <h6 class="text-secondary">No vaults yet</h6>
            <p class="text-secondary small">Create your first vault to start storing secrets.</p>
            <a href="vaults.php?action=create" class="btn btn-indigo">
                <i class="bi bi-plus-lg me-1"></i>Create Vault
            </a>
        </div>
        <?php else: ?>
        <div class="row g-3">
            <?php foreach ($myVaults as $vault): ?>
            <div class="col-md-6">
                <a href="vault.php?id=<?= $vault['id'] ?>" class="vault-card">
                    <div class="vault-icon" style="background:<?= e($vault['color']) ?>22;color:<?= e($vault['color']) ?>">
                        <i class="bi bi-safe2-fill"></i>
                    </div>
                    <div class="fw-semibold mb-1"><?= e($vault['name']) ?></div>
                    <div class="d-flex align-items-center gap-2">
                        <small class="text-secondary"><?= $vault['secret_count'] ?> secret<?= $vault['secret_count'] != 1 ? 's' : '' ?></small>
                        <span class="badge badge-permission bg-secondary text-uppercase" style="font-size:.6rem">
                            <?= e($vault['my_permission'] ?? 'read') ?>
                        </span>
                    </div>
                    <?php if ($vault['description']): ?>
                    <div class="text-secondary small mt-1 text-truncate"><?= e($vault['description']) ?></div>
                    <?php endif; ?>
                </a>
            </div>
            <?php endforeach; ?>
        </div>
        <a href="vaults.php?action=create" class="btn btn-outline-secondary w-100 mt-3">
            <i class="bi bi-plus-lg me-1"></i>New Vault
        </a>
        <?php endif; ?>
    </div>

    <!-- Recent secrets & activity -->
    <div class="col-lg-4">
        <h5 class="mb-3 fw-semibold"><i class="bi bi-clock-history me-2 text-indigo"></i>Recent Secrets</h5>
        <?php if (empty($recentSecrets)): ?>
        <div class="ss-card text-center py-4 text-secondary">
            <i class="bi bi-lock d-block display-6 mb-2"></i>
            <small>No secrets yet</small>
        </div>
        <?php else: ?>
        <?php foreach ($recentSecrets as $s): ?>
        <div class="secret-row mb-0" style="border-radius:.5rem;margin-bottom:.4rem!important">
            <div class="secret-icon">
                <i class="bi <?= secretTypeIcon($s['type']) ?>"></i>
            </div>
            <div class="flex-grow-1 min-w-0">
                <div class="fw-semibold text-truncate" style="font-size:.9rem"><?= e($s['name']) ?></div>
                <div class="text-secondary" style="font-size:.75rem">
                    <span class="me-2"><?= e($s['vault_name']) ?></span>
                    <span><?= timeAgo($s['updated_at']) ?></span>
                </div>
            </div>
            <a href="secret.php?id=<?= $s['id'] ?>" class="btn btn-sm btn-outline-secondary">
                <i class="bi bi-eye"></i>
            </a>
        </div>
        <?php endforeach; ?>
        <?php endif; ?>

        <?php if ($isAdmin && !empty($recentAudit)): ?>
        <h5 class="mt-4 mb-3 fw-semibold"><i class="bi bi-journal-text me-2 text-indigo"></i>Audit Log</h5>
        <div class="ss-card-sm" style="max-height:280px;overflow-y:auto">
            <?php foreach ($recentAudit as $log): ?>
            <div class="d-flex gap-2 align-items-start mb-2 pb-2" style="border-bottom:1px solid var(--ss-border)">
                <div class="avatar-circle" style="width:22px;height:22px;font-size:.6rem;flex-shrink:0">
                    <?= strtoupper(substr($log['username'] ?? '?', 0, 1)) ?>
                </div>
                <div style="font-size:.75rem">
                    <span class="text-secondary"><?= e($log['username'] ?? 'system') ?></span>
                    <span class="mx-1 text-secondary">—</span>
                    <span><?= e($log['action']) ?></span>
                    <div class="text-secondary"><?= timeAgo($log['created_at']) ?></div>
                </div>
            </div>
            <?php endforeach; ?>
        </div>
        <?php endif; ?>
    </div>
</div>

<?php pageFooter(); ?>
