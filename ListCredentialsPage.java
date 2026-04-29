import java.util.List;

/**
 * List credentials.
 *
 * Fix: passwords are MASKED in listing. Use the detail view's "Reveal" action
 * to see a single password on demand.
 */
public class ListCredentialsPage {
    public static void listCredentials(List<Credential> vault) {
        if (vault.isEmpty()) {
            System.out.println("No credentials saved.");
            return;
        }
        System.out.printf("%-3s | %-20s | %-20s | %-10s | %-15s | %s%n",
                "#", "Site", "Username", "Password", "Category", "Notes");
        System.out.println("-".repeat(100));
        for (int i = 0; i < vault.size(); i++) {
            Credential c = vault.get(i);
            System.out.printf("%-3d | %-20s | %-20s | %-10s | %-15s | %s%n",
                    i, trim(c.getSite(), 20), trim(c.getUsername(), 20),
                    "********", trim(c.getCategory(), 15), c.getNotes());
        }
    }

    private static String trim(String v, int n) {
        if (v == null) return "";
        return v.length() > n ? v.substring(0, n - 1) + "…" : v;
    }
}
