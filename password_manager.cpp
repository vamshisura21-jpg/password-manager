/*
 * Password Manager - Dev-C++ friendly (plain C, C89 style)
 * Save as password_manager.c  (File > Save As, type "C source files")
 * Compile & Run: press F11
 *
 * FILES CREATED (next to the .exe):
 *   master.dat -> HASH (a number) of the master password. Never the real password.
 *   vault.dat  -> all site+password entries, SCRAMBLED (unreadable in a text editor).
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define MAX_ENTRIES 100
#define FIELD       50
#define MASTER_FILE "master.dat"
#define VAULT_FILE  "vault.dat"

typedef struct {
    char site[FIELD];
    char pass[FIELD];
} Entry;

/* ---------- helpers ---------- */

static void read_line(const char *prompt, char *buf, size_t size)
{
    size_t n;
    int c;

    printf("%s", prompt);
    if (fgets(buf, (int)size, stdin) == NULL) {
        buf[0] = '\0';
        return;
    }
    n = strlen(buf);
    if (n > 0 && buf[n - 1] == '\n') {
        buf[n - 1] = '\0';
    } else {
        while ((c = getchar()) != '\n' && c != EOF) { }
    }
}

/* one-way hash (32-bit) */
static unsigned long hash_str(const char *s)
{
    unsigned long h = 5381UL;
    while (*s) {
        h = (h * 33UL + (unsigned char)*s) & 0xFFFFFFFFUL;
        s++;
    }
    return (h ^ 0x9E3779B9UL) & 0xFFFFFFFFUL;
}

/* scramble / unscramble (same function does both because XOR undoes itself) */
static void scramble(unsigned char *data, size_t n, const char *master)
{
    unsigned long x = (hash_str(master) ^ 0xDEADBEEFUL) & 0xFFFFFFFFUL;
    size_t i;

    if (x == 0) x = 1;
    for (i = 0; i < n; i++) {
        x ^= (x << 13) & 0xFFFFFFFFUL;
        x ^= (x >> 17);
        x ^= (x << 5) & 0xFFFFFFFFUL;
        data[i] ^= (unsigned char)(x & 0xFF);
    }
}

/* ---------- master password ---------- */

static int master_exists(void)
{
    FILE *f = fopen(MASTER_FILE, "r");
    if (f == NULL) return 0;
    fclose(f);
    return 1;
}

/* Feature 1 */
static void set_master(void)
{
    char p1[FIELD], p2[FIELD];
    FILE *f;

    if (master_exists()) {
        printf("A master password already exists.\n");
        return;
    }
    read_line("Create master password: ", p1, sizeof p1);
    if (strlen(p1) < 4) {
        printf("Too short (min 4 characters).\n");
        return;
    }
    read_line("Confirm master password: ", p2, sizeof p2);
    if (strcmp(p1, p2) != 0) {
        printf("Passwords do not match.\n");
        return;
    }
    f = fopen(MASTER_FILE, "w");
    if (f == NULL) {
        printf("Cannot write %s\n", MASTER_FILE);
        return;
    }
    fprintf(f, "%lu\n", hash_str(p1));
    fclose(f);
    printf("Master password set.\n");
}

/* asks for master password; returns 1 if correct */
static int check_master(char *out, size_t size)
{
    FILE *f;
    unsigned long saved = 0;

    f = fopen(MASTER_FILE, "r");
    if (f == NULL) {
        printf("No master password yet. Use option 1 first.\n");
        return 0;
    }
    if (fscanf(f, "%lu", &saved) != 1) {
        fclose(f);
        printf("Master file corrupted.\n");
        return 0;
    }
    fclose(f);

    read_line("Enter master password: ", out, size);
    if (hash_str(out) != saved) {
        printf("Wrong master password!\n");
        return 0;
    }
    return 1;
}

/* ---------- vault load / save ---------- */

static int load_vault(Entry *list, const char *master)
{
    FILE *f;
    size_t count;

    f = fopen(VAULT_FILE, "rb");
    if (f == NULL) return 0;
    count = fread(list, sizeof(Entry), MAX_ENTRIES, f);
    fclose(f);
    scramble((unsigned char *)list, count * sizeof(Entry), master);
    return (int)count;
}

static int save_vault(Entry *list, int count, const char *master)
{
    FILE *f;
    int ok = 0;
    size_t bytes = (size_t)count * sizeof(Entry);

    scramble((unsigned char *)list, bytes, master);
    f = fopen(VAULT_FILE, "wb");
    if (f != NULL) {
        ok = (fwrite(list, sizeof(Entry), (size_t)count, f) == (size_t)count);
        fclose(f);
    }
    scramble((unsigned char *)list, bytes, master);
    return ok;
}

static int find_site(Entry *list, int count, const char *site)
{
    int i;
    for (i = 0; i < count; i++) {
        if (strcmp(list[i].site, site) == 0) return i;
    }
    return -1;
}

/* ---------- features 2, 3, 4 ---------- */

/* Feature 2: add */
static void add_entry(void)
{
    char master[FIELD];
    Entry list[MAX_ENTRIES];
    Entry e;
    int count;

    if (!check_master(master, sizeof master)) return;
    count = load_vault(list, master);
    if (count >= MAX_ENTRIES) {
        printf("Vault is full.\n");
        return;
    }
    read_line("Site name: ", e.site, sizeof e.site);
    if (e.site[0] == '\0') {
        printf("Site cannot be empty.\n");
        return;
    }
    if (find_site(list, count, e.site) >= 0) {
        printf("Site already exists. Use option 4 to change it.\n");
        return;
    }
    read_line("Password: ", e.pass, sizeof e.pass);

    list[count] = e;
    count++;
    if (save_vault(list, count, master)) printf("Saved.\n");
    else printf("Error saving file.\n");
}

/* Feature 3: view */
static void view_entry(void)
{
    char master[FIELD], site[FIELD];
    Entry list[MAX_ENTRIES];
    int count, i;

    if (!check_master(master, sizeof master)) return;
    count = load_vault(list, master);
    if (count == 0) {
        printf("Vault is empty.\n");
        return;
    }
    read_line("Site to view: ", site, sizeof site);
    i = find_site(list, count, site);
    if (i < 0) printf("Not found.\n");
    else printf("Site: %s\nPassword: %s\n", list[i].site, list[i].pass);
}

/* Feature 4: change or delete */
static void modify_entry(void)
{
    char master[FIELD], site[FIELD], choice[8];
    Entry list[MAX_ENTRIES];
    int count, idx, i;

    if (!check_master(master, sizeof master)) return;
    count = load_vault(list, master);
    if (count == 0) {
        printf("Vault is empty.\n");
        return;
    }
    printf("Saved sites:\n");
    for (i = 0; i < count; i++) printf("  - %s\n", list[i].site);

    read_line("Site to modify: ", site, sizeof site);
    idx = find_site(list, count, site);
    if (idx < 0) {
        printf("Not found.\n");
        return;
    }
    read_line("(c)hange password or (d)elete entry? ", choice, sizeof choice);

    if (choice[0] == 'c' || choice[0] == 'C') {
        read_line("New password: ", list[idx].pass, sizeof list[idx].pass);
        if (save_vault(list, count, master)) printf("Password updated.\n");
        else printf("Error saving file.\n");
    } else if (choice[0] == 'd' || choice[0] == 'D') {
        for (i = idx; i < count - 1; i++) list[i] = list[i + 1];
        count--;
        if (save_vault(list, count, master)) printf("Entry deleted.\n");
        else printf("Error saving file.\n");
    } else {
        printf("Cancelled.\n");
    }
}

/* ---------- main ---------- */

int main(void)
{
    char choice[8];

    printf("=== Password Manager ===\n");
    if (!master_exists()) {
        printf("First run: please create a master password.\n");
        set_master();
    }

    for (;;) {
        printf("\n1) Set master password\n2) Add site & password\n"
               "3) View password\n4) Change / delete entry\n5) Exit\n");
        read_line("Choose: ", choice, sizeof choice);

        switch (choice[0]) {
            case '1': set_master();   break;
            case '2': add_entry();    break;
            case '3': view_entry();   break;
            case '4': modify_entry(); break;
            case '5': printf("Bye!\n"); return 0;
            default:  printf("Invalid choice.\n");
        }
    }
    return 0;
}
