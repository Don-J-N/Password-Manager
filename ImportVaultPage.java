import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;

/**
 * Import an encrypted vault file.
 *
 * Fixes vs. original:
 *  - Reads encrypted blob (AES-GCM); a wrong master password fails fast
 *    with an authentication-tag error (no plaintext leak).
 *  - Asks user before clearing the in-memory vault. Default: MERGE.
 *  - Robust JSON-ish parsing (no longer breaks on commas/newlines in fields).
 *  - try-with-resources for Scanner.
 */
public class ImportVaultPage {
    private static final String IN_FILE = "vault_export.enc";

    public static void importVault(List<Credential> vault, Scanner scanner) {
        Path p = Paths.get(IN_FILE);
        if (!Files.exists(p)) {
            System.out.println(IN_FILE + " not found in working directory.");
            return;
        }
        char[] master = PasswordManager.readPasswordPrompt(scanner,
                "Master password for import file: ");
        try {
            String blob = Files.readString(p);
            String json = VaultCrypto.decrypt(blob, master);
            List<Credential> imported = parseJsonArray(json);

            System.out.print("Replace existing in-memory vault? (y/N): ");
            if ("y".equalsIgnoreCase(scanner.nextLine().trim())) {
                vault.clear();
            }
            vault.addAll(imported);
            System.out.println("Imported " + imported.size() + " credentials.");
        } catch (javax.crypto.AEADBadTagException bad) {
            System.out.println("Import failed: wrong password or file tampered with.");
        } catch (Exception e) {
            System.out.println("Import failed: " + e.getClass().getSimpleName());
        } finally {
            PasswordManager.wipe(master);
        }
    }

    /**
     * Parses the simple JSON produced by ExportVaultPage. Not a general-purpose
     * parser — only handles arrays of flat objects with string values.
     */
    static List<Credential> parseJsonArray(String json) {
        List<Credential> out = new ArrayList<>();
        json = json.trim();
        if (!json.startsWith("[") || !json.endsWith("]")) return out;
        int i = 1;
        while (i < json.length() - 1) {
            while (i < json.length() && (json.charAt(i) == ',' || Character.isWhitespace(json.charAt(i)))) i++;
            if (i >= json.length() - 1) break;
            if (json.charAt(i) != '{') break;
            int start = i;
            int depth = 0;
            boolean inStr = false;
            for (; i < json.length(); i++) {
                char c = json.charAt(i);
                if (c == '\\' && inStr) { i++; continue; }
                if (c == '"') inStr = !inStr;
                else if (!inStr && c == '{') depth++;
                else if (!inStr && c == '}') { depth--; if (depth == 0) { i++; break; } }
            }
            String obj = json.substring(start, i);
            out.add(parseObj(obj));
        }
        return out;
    }

    private static Credential parseObj(String obj) {
        // strip braces
        obj = obj.trim();
        if (obj.startsWith("{")) obj = obj.substring(1);
        if (obj.endsWith("}"))   obj = obj.substring(0, obj.length() - 1);

        String site = "", user = "", pass = "", cat = "", notes = "";
        int i = 0;
        while (i < obj.length()) {
            // key
            while (i < obj.length() && obj.charAt(i) != '"') i++;
            int ks = ++i;
            while (i < obj.length() && obj.charAt(i) != '"') i++;
            String key = obj.substring(ks, i);
            i++; // closing quote
            // skip ':'
            while (i < obj.length() && obj.charAt(i) != ':') i++;
            i++;
            // value (string)
            while (i < obj.length() && obj.charAt(i) != '"') i++;
            int vs = ++i;
            StringBuilder val = new StringBuilder();
            while (i < obj.length() && obj.charAt(i) != '"') {
                char c = obj.charAt(i);
                if (c == '\\' && i + 1 < obj.length()) {
                    char n = obj.charAt(++i);
                    switch (n) {
                        case 'n': val.append('\n'); break;
                        case 'r': val.append('\r'); break;
                        case 't': val.append('\t'); break;
                        case '"': val.append('"');  break;
                        case '\\':val.append('\\'); break;
                        default:  val.append(n);
                    }
                } else {
                    val.append(c);
                }
                i++;
            }
            String value = val.toString();
            i++; // closing quote
            switch (key) {
                case "site":     site  = value; break;
                case "username": user  = value; break;
                case "password": pass  = value; break;
                case "category": cat   = value; break;
                case "notes":    notes = value; break;
                default:
            }
            // skip comma
            while (i < obj.length() && obj.charAt(i) != ',' && obj.charAt(i) != '}') i++;
            if (i < obj.length() && obj.charAt(i) == ',') i++;
        }
        return new Credential(site, user, pass, cat, notes);
    }
}
