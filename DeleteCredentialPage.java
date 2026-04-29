import java.util.List;
import java.util.Scanner;

/**
 * Delete credential.
 *
 * Fix: integer parsing is guarded; out-of-range and non-numeric input
 * print a friendly error instead of crashing.
 */
public class DeleteCredentialPage {
    public static void deleteCredential(List<Credential> vault, Scanner scanner) {
        ListCredentialsPage.listCredentials(vault);
        if (vault.isEmpty()) return;
        System.out.print("Index to delete: ");
        Integer idx = PasswordManager.parseIndex(scanner.nextLine(), vault.size());
        if (idx == null) { System.out.println("Invalid index."); return; }
        Credential c = vault.get(idx);
        System.out.print("Confirm delete '" + c.getSite() + "'? (y/n): ");
        if (!"y".equalsIgnoreCase(scanner.nextLine().trim())) {
            System.out.println("Cancelled.");
            return;
        }
        vault.remove((int) idx);
        System.out.println("Deleted.");
    }
}
