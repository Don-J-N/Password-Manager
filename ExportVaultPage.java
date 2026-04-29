import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Set;

/**
 * Export the vault as an *encrypted* blob.
 *
 * Fixes vs. plaintext CSV original:
 *  - Encryption: AES-GCM via VaultCrypto (master password derives key)
 *  - Encoding: JSON, so commas/newlines in fields no longer corrupt the file
 *  - File permissions: 0600 on POSIX systems
 *  - Resource handling: Files.writeString (closes automatically)
 */
public class ExportVaultPage {
    private static final String OUT_FILE = "vault_export.enc";

    public static void exportVault(List<Credential> vault, char[] masterPassword) {
        try {
            String json = toJson(vault);
            String blob = VaultCrypto.encrypt(json, masterPassword);
            Path p = Paths.get(OUT_FILE);
            Files.writeString(p, blob);
            tightenPermissions(p);
            System.out.println("Vault exported (encrypted) to " + OUT_FILE);
        } catch (Exception e) {
            System.out.println("Export failed: " + e.getClass().getSimpleName());
        }
    }

    private static void tightenPermissions(Path p) {
        try {
            // POSIX-only; silently no-op on Windows.
            Set<PosixFilePermission> perms =
                    PosixFilePermissions.fromString("rw-------");
            Files.setPosixFilePermissions(p, perms);
        } catch (UnsupportedOperationException | IOException ignore) {
            // Windows or sandbox without POSIX support — fine.
        }
    }

    /** Minimal hand-rolled JSON to avoid external deps. */
    private static String toJson(List<Credential> vault) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < vault.size(); i++) {
            if (i > 0) sb.append(',');
            Credential c = vault.get(i);
            sb.append('{')
              .append(kv("site", c.getSite())).append(',')
              .append(kv("username", c.getUsername())).append(',')
              .append(kv("password", c.getPassword())).append(',')
              .append(kv("category", c.getCategory())).append(',')
              .append(kv("notes", c.getNotes()))
              .append('}');
        }
        return sb.append(']').toString();
    }

    private static String kv(String k, String v) {
        return '"' + k + "\":\"" + escape(v) + '"';
    }

    private static String escape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }
}
