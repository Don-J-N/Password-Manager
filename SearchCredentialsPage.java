import java.util.List;
import java.util.Scanner;

/**
 * Search credentials by query (case-insensitive).
 *
 * Fix: passwords masked in results.
 */
public class SearchCredentialsPage {
    public static void searchCredentials(List<Credential> vault, Scanner scanner) {
        System.out.print("Search query: ");
        String query = scanner.nextLine().toLowerCase().trim();
        if (query.isEmpty()) { System.out.println("Empty query."); return; }
        int hits = 0;
        for (int i = 0; i < vault.size(); i++) {
            Credential c = vault.get(i);
            if (c.getSite().toLowerCase().contains(query)
                    || c.getUsername().toLowerCase().contains(query)
                    || c.getCategory().toLowerCase().contains(query)
                    || c.getNotes().toLowerCase().contains(query)) {
                System.out.printf("%d: %s | %s | %s | %s | %s%n",
                        i, c.getSite(), c.getUsername(), "********",
                        c.getCategory(), c.getNotes());
                hits++;
            }
        }
        if (hits == 0) System.out.println("No matches.");
    }
}
