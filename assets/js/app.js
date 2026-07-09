'use strict';

// ── Theme toggle ──────────────────────────────────────────────────────────────
(function initTheme() {
    const saved = localStorage.getItem('ss-theme') ||
        (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
    applyTheme(saved, false);
})();

function applyTheme(theme, save) {
    document.documentElement.setAttribute('data-theme', theme);
    document.documentElement.setAttribute('data-bs-theme', theme);
    if (save) localStorage.setItem('ss-theme', theme);
    const icon = document.getElementById('themeIcon');
    if (icon) {
        icon.className = theme === 'dark' ? 'bi bi-sun-fill' : 'bi bi-moon-fill';
    }
    const btn = document.getElementById('themeToggle');
    if (btn) btn.title = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
}

document.addEventListener('DOMContentLoaded', function () {
    const btn = document.getElementById('themeToggle');
    if (!btn) return;
    // Sync icon with current theme on load
    const current = document.documentElement.getAttribute('data-theme') || 'dark';
    applyTheme(current, false);
    btn.addEventListener('click', function () {
        const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        applyTheme(next, true);
    });
});

// ── Copy to clipboard ─────────────────────────────────────────────────────────
document.addEventListener('click', function (e) {
    const btn = e.target.closest('[data-copy]');
    if (!btn) return;
    const text = btn.dataset.copy;
    navigator.clipboard.writeText(text).then(() => {
        btn.classList.add('copied');
        const orig = btn.innerHTML;
        btn.innerHTML = '<i class="bi bi-check-lg me-1"></i>Copied!';
        setTimeout(() => {
            btn.classList.remove('copied');
            btn.innerHTML = orig;
        }, 1500);
    });
});

// ── Toggle secret visibility ──────────────────────────────────────────────────
document.addEventListener('click', function (e) {
    const btn = e.target.closest('[data-reveal]');
    if (!btn) return;
    const targetId = btn.dataset.reveal;
    const el = document.getElementById(targetId);
    if (!el) return;
    if (el.dataset.visible === '1') {
        el.textContent = el.dataset.masked;
        el.dataset.visible = '0';
        btn.innerHTML = '<i class="bi bi-eye"></i>';
    } else {
        el.textContent = el.dataset.value;
        el.dataset.visible = '1';
        btn.innerHTML = '<i class="bi bi-eye-slash"></i>';
    }
});

// ── Password strength meter ───────────────────────────────────────────────────
const pwdInput = document.getElementById('password');
const strengthBar = document.getElementById('strengthBar');
const strengthLabel = document.getElementById('strengthLabel');

if (pwdInput && strengthBar) {
    pwdInput.addEventListener('input', function () {
        const val = this.value;
        let score = 0;
        if (val.length >= 8)  score++;
        if (val.length >= 12) score++;
        if (/[A-Z]/.test(val)) score++;
        if (/[0-9]/.test(val)) score++;
        if (/[^A-Za-z0-9]/.test(val)) score++;

        const colors = ['#f87171', '#fb923c', '#fbbf24', '#34d399', '#6366f1'];
        const labels = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
        const pct    = (score / 5) * 100;

        strengthBar.style.width = pct + '%';
        strengthBar.style.background = colors[score - 1] || '#334155';
        if (strengthLabel) strengthLabel.textContent = score > 0 ? labels[score - 1] : '';
    });
}

// ── Password generator ────────────────────────────────────────────────────────
const genBtn = document.getElementById('generatePassword');
if (genBtn) {
    genBtn.addEventListener('click', function () {
        const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+';
        const length = parseInt(document.getElementById('pwdLength')?.value || '20', 10);
        const arr = new Uint8Array(length);
        crypto.getRandomValues(arr);
        let pwd = '';
        for (const byte of arr) {
            pwd += chars[byte % chars.length];
        }
        const input = document.getElementById('secret_value') || document.getElementById('password');
        if (input) {
            input.value = pwd;
            input.dispatchEvent(new Event('input'));
        }
    });
}

// ── Auto-dismiss alerts ───────────────────────────────────────────────────────
setTimeout(() => {
    document.querySelectorAll('.alert-success, .alert-info').forEach(el => {
        const bsAlert = bootstrap.Alert.getOrCreateInstance(el);
        bsAlert.close();
    });
}, 4000);

// ── Confirm dangerous actions ─────────────────────────────────────────────────
document.addEventListener('submit', function (e) {
    const form = e.target;
    const msg  = form.dataset.confirm;
    if (msg && !confirm(msg)) {
        e.preventDefault();
    }
});

// ── Expiry countdown ──────────────────────────────────────────────────────────
document.querySelectorAll('[data-expiry]').forEach(el => {
    const ts = parseInt(el.dataset.expiry, 10) * 1000;
    function update() {
        const diff = ts - Date.now();
        if (diff <= 0) { el.textContent = 'Expired'; el.classList.add('text-danger'); return; }
        const h = Math.floor(diff / 3600000);
        const m = Math.floor((diff % 3600000) / 60000);
        const s = Math.floor((diff % 60000) / 1000);
        el.textContent = h > 0 ? `${h}h ${m}m` : `${m}m ${s}s`;
    }
    update();
    setInterval(update, 1000);
});
