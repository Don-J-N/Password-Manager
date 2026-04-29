import java.io.Console;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;

/**
 * Hardened CLI password manager.
 *
 * Security fixes vs. original:
 *  - Master password gate on startup (held only as char[], cleared after use)
 *  - SecureRandom (not Random) for password generation
 *  - Passwords never printed by default — listing masks them
 *  - Edit flow does NOT echo current password as a default hint
 *  - Robust integer parsing (no NumberFormatException crashes)
 *  - Encrypted vault via Export/Import (see VaultCrypto)
 */
public class PasswordManager {

    // No more `static List<Credential> vault` — encapsulated in a session object.
    static final class VaultSession {
        final List<Credential> credentials = new ArrayList<>();
        char[] masterPassword;  // cleared on exit; never logged
    }

    public static void main(String[] args) {
        VaultSession session = new VaultSession();
        try (Scanner scanner = new Scanner(System.in)) {
            System.out.println("Welcome to Java Password Manager");
            session.masterPassword = readPasswordPrompt(scanner, "Set master password: ");
            char[] confirm = readPasswordPrompt(scanner, "Confirm master password: ");
            if (!java.util.Arrays.equals(session.masterPassword, confirm)) {
                System.out.println("Master passwords do not match. Exiting.");
                return;
            }
            wipe(confirm);

            while (true) {
                System.out.println("\nDashboard:");
                System.out.println("1. Add Credential");
                System.out.println("2. List Credentials");
                System.out.println("3. Delete Credential");
                System.out.println("4. Search");
                System.out.println("5. Export Vault (encrypted)");
                System.out.println("6. Import Vault (encrypted)");
                System.out.println("7. Add Credential (guided, optional generator)");
                System.out.println("8. Credential Detail");
                System.out.println("9. Exit");
                System.out.print("Choose: ");
                String choice = scanner.nextLine();
                switch (choice) {
                    case "1": AddCredentialPage.addCredential(session.credentials, scanner); break;
                    case "2": ListCredentialsPage.listCredentials(session.credentials); break;
                    case "3": DeleteCredentialPage.deleteCredential(session.credentials, scanner); break;
                    case "4": SearchCredentialsPage.searchCredentials(session.credentials, scanner); break;
                    case "5": ExportVaultPage.exportVault(session.credentials, session.masterPassword); break;
                    case "6": ImportVaultPage.importVault(session.credentials, scanner); break;
                    case "7": addCredentialGuided(session.credentials, scanner); break;
                    case "8": credentialDetail(session.credentials, scanner); break;
                    case "9": System.out.println("Goodbye!"); return;
                    default:  System.out.println("Invalid choice.");
                }
            }
        } finally {
            wipe(session.masterPassword);
        }
    }

    // ---- guided add with optional generator ----
    static void addCredentialGuided(List<Credential> vault, Scanner scanner) {
        System.out.println("\u001B[43m\u001B[30mLet's add a new credential\u001B[0m");
        String site = prompt(scanner, "App / site name: ");
        String user = prompt(scanner, "Username: ");
        System.out.print("Generate password for me? (y/n): ");
        String gen = scanner.nextLine();
        String pass;
        if (gen.equalsIgnoreCase("y")) {
            pass = generatePassword(16);
            System.out.println("Generated: " + pass);
        } else {
            pass = readSecret(scanner, "Password: ");
        }
        String cat = prompt(scanner, "Category: ");
        String notes = prompt(scanner, "Notes: ");
        vault.add(new Credential(site, user, pass, cat, notes));
        System.out.println("\u001B[42m\u001B[30mCredential added\u001B[0m");
    }

    // ---- detail view ----
    static void credentialDetail(List<Credential> vault, Scanner scanner) {
        ListCredentialsPage.listCredentials(vault);
        Integer idx = parseIndex(prompt(scanner, "Index to view: "), vault.size());
        if (idx == null) { System.out.println("Invalid index."); return; }
        Credential c = vault.get(idx);
        System.out.println("\u001B[46m\u001B[30mApp: " + c.getSite() + "\u001B[0m");
        System.out.println("Username: " + c.getUsername());
        System.out.println("Password: ********");
        System.out.println("Category: " + c.getCategory());
        System.out.println("Notes:    " + c.getNotes());
        System.out.println("[1] Edit  [2] Delete  [3] Reveal Password  [4] Back");
        switch (scanner.nextLine()) {
            case "1": editCredential(c, scanner); break;
            case "2": vault.remove((int) idx); System.out.println("Deleted."); break;
            case "3":
                System.out.println("Password: " + c.getPassword());
                System.out.println("(Press Enter to clear screen.)");
                scanner.nextLine();
                clearScreen();
                break;
            default:
        }
    }

    static void editCredential(Credential c, Scanner scanner) {
        // Notice: we do NOT echo the current password in the prompt.
        String site = prompt(scanner, "New app name (blank to keep): ");
        if (!site.isEmpty()) c.setSite(site);
        String user = prompt(scanner, "New username (blank to keep): ");
        if (!user.isEmpty()) c.setUsername(user);
        String pass = readSecret(scanner, "New password (blank to keep): ");
        if (!pass.isEmpty()) c.setPassword(pass);
        String cat = prompt(scanner, "New category (blank to keep): ");
        if (!cat.isEmpty()) c.setCategory(cat);
        String notes = prompt(scanner, "New notes (blank to keep): ");
        if (!notes.isEmpty()) c.setNotes(notes);
        System.out.println("Updated.");
    }

    // ---- helpers ----

    static String generatePassword(int length) {
        // SecureRandom — cryptographically strong
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*";
        SecureRandom rng = new SecureRandom();
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) sb.append(chars.charAt(rng.nextInt(chars.length())));
        return sb.toString();
    }

    static String prompt(Scanner s, String label) {
        System.out.print(label);
        return s.nextLine();
    }

    /** Read a secret. Uses System.console() (no echo) when available; falls back to Scanner. */
    static String readSecret(Scanner s, String label) {
        Console c = System.console();
        if (c != null) {
            char[] buf = c.readPassword(label);
            String out = new String(buf);
            wipe(buf);
            return out;
        }
        // Fallback (e.g. inside an IDE) — visible echo
        return prompt(s, label);
    }

    static char[] readPasswordPrompt(Scanner s, String label) {
        Console c = System.console();
        if (c != null) {
            return c.readPassword(label);
        }
        System.out.print(label);
        return s.nextLine().toCharArray();
    }

    /** Parse a non-negative bounded int, or null on failure. */
    static Integer parseIndex(String raw, int sizeExclusive) {
        try {
            int v = Integer.parseInt(raw.trim());
            if (v < 0 || v >= sizeExclusive) return null;
            return v;
        } catch (NumberFormatException nfe) {
            return null;
        }
    }

    static void wipe(char[] data) {
        if (data == null) return;
        java.util.Arrays.fill(data, '\0');
    }

    static void clearScreen() {
        // ANSI clear; harmless on terminals that don't support it
        System.out.print("\u001B[2J\u001B[H");
    }
}
