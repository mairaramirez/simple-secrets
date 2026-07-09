<?php
/**
 * SimpleSecrets - Application Configuration
 * Edit these values before running install.php
 */

return [
    // Application
    'app_name'        => 'SimpleSecrets',
    'app_url'         => '',          // Leave empty for auto-detection
    'timezone'        => 'UTC',

    // Database (SQLite = simplest for shared hosting; set driver to 'mysql' for MySQL)
    'db' => [
        'driver'   => 'sqlite',       // 'sqlite' or 'mysql'
        'path'     => __DIR__ . '/../data/secrets.db',  // SQLite path
        'host'     => 'localhost',    // MySQL host
        'port'     => 3306,           // MySQL port
        'name'     => 'simple_secrets', // MySQL database name
        'user'     => '',             // MySQL username
        'password' => '',             // MySQL password
        'charset'  => 'utf8mb4',
    ],

    // Encryption — CHANGE THIS to a random 32-char+ string, NEVER commit it!
    // Generate with: php -r "echo bin2hex(random_bytes(32));"
    'encryption_key'  => '', // Set during install, stored in data/.key

    // Sessions
    'session_lifetime'  => 7200,      // seconds (2 hours)
    'session_name'      => 'SSVAULT',

    // Security
    'bcrypt_cost'       => 12,
    'max_login_attempts'=> 5,
    'lockout_minutes'   => 15,

    // Shared links defaults
    'share_default_ttl' => 24,        // hours
    'share_max_views'   => 10,

    // Registration
    'allow_registration' => true,     // Set false to allow only admin to create users
    'require_admin_approval' => false,
];
