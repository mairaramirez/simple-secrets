<?php
declare(strict_types=1);

/**
 * AES-256-GCM encryption / decryption.
 * Each ciphertext is self-contained: base64( iv [12 bytes] | tag [16 bytes] | ciphertext ).
 */
class Crypto
{
    private const CIPHER = 'aes-256-gcm';
    private const IV_LEN = 12;
    private const TAG_LEN = 16;
    private static string $masterKey = '';

    public static function init(string $hexKey): void
    {
        if (strlen($hexKey) < 64) {
            throw new RuntimeException('Encryption key too short. Run the installer again.');
        }
        // Derive a 32-byte key from the hex master key
        self::$masterKey = hash('sha256', hex2bin($hexKey), true);
    }

    /**
     * Encrypt a plaintext string. Returns a base64-encoded blob.
     */
    public static function encrypt(string $plaintext): string
    {
        $iv  = random_bytes(self::IV_LEN);
        $tag = '';
        $ct  = openssl_encrypt($plaintext, self::CIPHER, self::$masterKey, OPENSSL_RAW_DATA, $iv, $tag, '', self::TAG_LEN);
        if ($ct === false) {
            throw new RuntimeException('Encryption failed.');
        }
        return base64_encode($iv . $tag . $ct);
    }

    /**
     * Decrypt a blob produced by encrypt(). Returns plaintext or throws.
     */
    public static function decrypt(string $blob): string
    {
        $raw = base64_decode($blob, strict: true);
        if ($raw === false || strlen($raw) < self::IV_LEN + self::TAG_LEN + 1) {
            throw new RuntimeException('Invalid ciphertext.');
        }
        $iv  = substr($raw, 0, self::IV_LEN);
        $tag = substr($raw, self::IV_LEN, self::TAG_LEN);
        $ct  = substr($raw, self::IV_LEN + self::TAG_LEN);
        $pt  = openssl_decrypt($ct, self::CIPHER, self::$masterKey, OPENSSL_RAW_DATA, $iv, $tag);
        if ($pt === false) {
            throw new RuntimeException('Decryption failed — data may be tampered.');
        }
        return $pt;
    }

    /**
     * Generate a new random hex key (64 hex chars = 256 bits).
     */
    public static function generateKey(): string
    {
        return bin2hex(random_bytes(32));
    }

    /**
     * Constant-time token comparison.
     */
    public static function timingSafeEquals(string $a, string $b): bool
    {
        return hash_equals($a, $b);
    }

    /**
     * Generate a secure random URL-safe token.
     */
    public static function token(int $bytes = 32): string
    {
        return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
    }
}
