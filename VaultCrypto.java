import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Vault encryption helper.
 *
 * Master password → PBKDF2-HMAC-SHA256 (310k iterations, 16-byte salt) → 256-bit AES key.
 * Plaintext → AES-GCM (12-byte IV, 128-bit tag) → ciphertext.
 *
 * Storage layout (base64 single line):
 *   v1.<iterations>.<saltB64>.<ivB64>.<ciphertextB64>
 *
 * Critical fixes vs. plaintext CSV export:
 *  - Confidentiality: AES-GCM
 *  - Integrity: GCM authentication tag detects tampering
 *  - KDF: PBKDF2 with high iteration count and per-vault salt
 *  - IV: fresh per encryption (nonce reuse with GCM = catastrophic)
 */
public final class VaultCrypto {
    private static final String FORMAT_PREFIX = "v1";
    private static final int PBKDF2_ITERATIONS = 310_000;
    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES   = 12;
    private static final int KEY_BITS   = 256;
    private static final int GCM_TAG_BITS = 128;

    private VaultCrypto() {}

    public static String encrypt(String plaintext, char[] masterPassword) throws Exception {
        SecureRandom rng = new SecureRandom();
        byte[] salt = new byte[SALT_BYTES];
        rng.nextBytes(salt);
        byte[] iv = new byte[IV_BYTES];
        rng.nextBytes(iv);

        SecretKey key = deriveKey(masterPassword, salt, PBKDF2_ITERATIONS);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

        Base64.Encoder b64 = Base64.getEncoder();
        return String.join(".",
                FORMAT_PREFIX,
                Integer.toString(PBKDF2_ITERATIONS),
                b64.encodeToString(salt),
                b64.encodeToString(iv),
                b64.encodeToString(ct));
    }

    public static String decrypt(String blob, char[] masterPassword) throws Exception {
        String[] parts = blob.trim().split("\\.");
        if (parts.length != 5 || !FORMAT_PREFIX.equals(parts[0])) {
            throw new IllegalArgumentException("Unsupported vault format");
        }
        int iters = Integer.parseInt(parts[1]);
        Base64.Decoder b64 = Base64.getDecoder();
        byte[] salt = b64.decode(parts[2]);
        byte[] iv   = b64.decode(parts[3]);
        byte[] ct   = b64.decode(parts[4]);

        SecretKey key = deriveKey(masterPassword, salt, iters);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] pt = cipher.doFinal(ct);  // throws AEADBadTagException if tampered or wrong password
        return new String(pt, StandardCharsets.UTF_8);
    }

    private static SecretKey deriveKey(char[] password, byte[] salt, int iters) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iters, KEY_BITS);
        try {
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = f.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            spec.clearPassword();  // best-effort scrub
        }
    }
}
