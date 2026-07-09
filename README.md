# SimpleSecrets

Vibeconding project of a self-hosted, PHP 8 password/secret manager for shared hosting. No Composer, no Node, no framework — just drop the files and run.

## Features

- **Vaults** — organize secrets into labeled, color-coded vaults
- **Secrets** — store passwords, SSH keys, API keys, environment variables, secure notes, credit cards
- **Temporary secrets** — auto-expire after a configurable duration
- **Share links** — time-limited, view-count-limited, optionally password-protected public URLs
- **User management** — admin panel to create/edit/activate/deactivate users
- **Vault members** — share vaults with granular permissions (read / write / admin)
- **Audit log** — every action is logged with user, action, resource, and IP
- **Profile** — users can update email, change password, view their activity

## Security

| Measure | Implementation |
|---|---|
| Encryption | AES-256-GCM (OpenSSL), unique IV per secret |
| Key storage | `data/.key` — outside web root on proper hosting |
| Passwords | bcrypt (cost 12) |
| Sessions | HTTPOnly, SameSite=Strict, 2h timeout, regenerated on login |
| CSRF | Double-submit token on every state-changing form |
| SQL injection | PDO prepared statements everywhere |
| XSS | `htmlspecialchars()` on all output |
| Rate limiting | Login attempts tracked per username+IP; 15-minute lockout |
| Directory listing | Disabled via `.htaccess` |
| Sensitive files | `data/`, `includes/`, `config/` blocked via `.htaccess` |
| Security headers | X-Frame-Options, X-Content-Type-Options, CSP, Referrer-Policy |

## Requirements

- PHP 8.0+ with extensions: `pdo`, `pdo_sqlite` (or `pdo_mysql`), `openssl`
- Apache with `mod_rewrite` (for `.htaccess`)
- OR Nginx (see Nginx config below)

## Installation

1. Upload all files to your web hosting directory.
2. Make the `data/` directory writable:
   ```bash
   chmod 750 data/
   ```
3. Visit `https://yourdomain.com/install.php` in your browser.
4. Fill in the admin credentials and choose SQLite or MySQL.
5. Click **Install**. The encryption key is auto-generated in `data/.key`.
6. **Delete or rename `install.php`** immediately after setup.
7. **Back up `data/.key`** — losing it means losing all secrets.

## File structure

```
simple-secrets/
├── .htaccess              Security hardening + PHP settings
├── index.php              Login page
├── register.php           Self-registration (toggle in config)
├── logout.php
├── dashboard.php          Overview / stats
├── vaults.php             Vault CRUD + member management
├── vault.php              Single vault view + secret search
├── secret.php             Create / edit / view secret
├── share.php              Create / manage share links
├── shared.php             Public share link viewer (no login)
├── users.php              Admin: user management + audit log
├── profile.php            User profile, password change, activity
├── install.php            One-time installer (delete after use!)
├── config/
│   └── app.php            App configuration
├── includes/
│   ├── bootstrap.php      Loader, security headers, session start
│   ├── Database.php       PDO wrapper (SQLite + MySQL)
│   ├── Auth.php           Login, sessions, rate limiting, audit
│   ├── Crypto.php         AES-256-GCM encrypt/decrypt
│   ├── CSRF.php           CSRF token generation and verification
│   ├── functions.php      Helpers (e(), flash, permission checks…)
│   └── layout.php         Shared HTML header/footer
├── assets/
│   ├── css/style.css      Dark theme UI
│   └── js/app.js          Copy, reveal, password generator, etc.
└── data/                  Writable — SQLite DB + encryption key
    └── .htaccess          Deny all web access
```

## Nginx configuration

```nginx
server {
    listen 443 ssl;
    server_name yourdomain.com;
    root /var/www/simple-secrets;
    index index.php;

    # Block sensitive directories
    location ~ ^/(data|includes|config)/ { deny all; }
    location ~ /\. { deny all; }

    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }
}
```

## Configuration (`config/app.php`)

| Key | Default | Description |
|---|---|---|
| `app_name` | SimpleSecrets | Application name |
| `db.driver` | sqlite | `sqlite` or `mysql` |
| `session_lifetime` | 7200 | Session TTL in seconds |
| `bcrypt_cost` | 12 | bcrypt work factor |
| `max_login_attempts` | 5 | Before lockout |
| `lockout_minutes` | 15 | Lockout duration |
| `allow_registration` | true | Allow self-registration |
| `require_admin_approval` | false | Require admin to activate new users |
| `share_default_ttl` | 24 | Default share link expiry (hours) |

## Production hardening checklist

- [ ] Delete `install.php` after setup
- [ ] Backup `data/.key` to a secure location
- [ ] Enable HTTPS and uncomment HSTS in `.htaccess`
- [ ] Set `data/` to `chmod 750` and owned by the web server user
- [ ] Move `data/` above web root if your host allows it (update `config/app.php`)
- [ ] Set `allow_registration = false` if you don't want public sign-ups
- [ ] Enable PHP error logging (not display) in production

## Author

Created by **Eduardo Mendez** — [eduardomendez.dev/projects/simple-secrets](https://eduardomendez.dev/projects/simple-secrets)

## License

MIT — use freely, at your own risk.
