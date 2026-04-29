/**
 * Credential model.
 *
 * Changes vs. original:
 *  - Fields are private with getters/setters (encapsulation).
 *  - toString() deliberately masks the password so accidental logging
 *    won't leak secrets.
 */
public class Credential {
    private String site;
    private String username;
    private String password;
    private String category;
    private String notes;

    public Credential(String site, String username, String password,
                      String category, String notes) {
        this.site = site == null ? "" : site;
        this.username = username == null ? "" : username;
        this.password = password == null ? "" : password;
        this.category = category == null ? "" : category;
        this.notes = notes == null ? "" : notes;
    }

    public String getSite()     { return site; }
    public String getUsername() { return username; }
    public String getPassword() { return password; }
    public String getCategory() { return category; }
    public String getNotes()    { return notes; }

    public void setSite(String s)     { if (s != null) this.site = s; }
    public void setUsername(String u) { if (u != null) this.username = u; }
    public void setPassword(String p) { if (p != null) this.password = p; }
    public void setCategory(String c) { if (c != null) this.category = c; }
    public void setNotes(String n)    { if (n != null) this.notes = n; }

    @Override
    public String toString() {
        // NEVER include password in toString — defends against accidental logging.
        return String.format("Credential[site=%s, username=%s, category=%s]",
                site, username, category);
    }
}
