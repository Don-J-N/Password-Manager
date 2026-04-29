import java.util.List;
import java.util.Scanner;

/**
 * Add credential page.
 *
 * Fixes:
 *  - Validates non-empty site (everything else may be blank).
 *  - Reads password without echo when a system console is attached.
 *  - Trims input to avoid whitespace surprises.
 */
public class AddCredentialPage {
    public static void addCredential(List<Credential> vault, Scanner scanner) {
        String site = prompt(scanner, "Site/App: ");
        if (site.isEmpty()) { System.out.println("Site is required."); return; }
        String user  = prompt(scanner, "Username: ");
        String pass  = PasswordManager.readSecret(scanner, "Password: ");
        String cat   = prompt(scanner, "Category: ");
        String notes = prompt(scanner, "Notes: ");
        vault.add(new Credential(site, user, pass, cat, notes));
        System.out.println("Credential added.");
    }

    private static String prompt(Scanner s, String label) {
        System.out.print(label);
        return s.nextLine().trim();
    }
}
