/* ScamShield link scanner (C99).
 * stdin : "B<TAB>name1,name2<TAB>domain1,domain2" brand lines, then "T<TAB>message".
 * stdout: "U<TAB>link<TAB>flag,flag" for every link found ("-" when no flags). */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEXT_MAX 4096
#define MAX_BRANDS 64
#define FLAGS_MAX 512

typedef struct { char names[128]; char domains[256]; } Brand;

static const char *SHORTENERS[] = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "tiny.cc", "shorturl.at", "ow.ly", NULL};
static const char *ODD_TLDS[] = {"xyz", "top", "click", "live", "shop", "vip", "icu", "buzz", "site", "online", "link", "cfd", "sbs", "tk", "ml", "ga", "cf", "gq", "page", "ink", "store", NULL};
static const char *COMMON_TLDS[] = {"com", "in", "net", "org", "info", "app", NULL};

static int in_list(const char *s, const char **list) {
    for (int i = 0; list[i]; i++)
        if (strcmp(s, list[i]) == 0) return 1;
    return 0;
}

static int levenshtein(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    int *prev = malloc((lb + 1) * sizeof(int));
    int *cur = malloc((lb + 1) * sizeof(int));
    if (!prev || !cur) { free(prev); free(cur); return 999; }
    for (size_t j = 0; j <= lb; j++) prev[j] = (int)j;
    for (size_t i = 1; i <= la; i++) {
        cur[0] = (int)i;
        for (size_t j = 1; j <= lb; j++) {
            int cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
            int best = prev[j] + 1;
            if (cur[j - 1] + 1 < best) best = cur[j - 1] + 1;
            if (prev[j - 1] + cost < best) best = prev[j - 1] + cost;
            cur[j] = best;
        }
        int *t = prev; prev = cur; cur = t;
    }
    int d = prev[lb];
    free(prev);
    free(cur);
    return d;
}

static void add_flag(char *flags, const char *f) {
    if (strlen(flags) + strlen(f) + 2 >= FLAGS_MAX) return;
    if (*flags) strcat(flags, ",");
    strcat(flags, f);
}

/* Returns the next comma-separated item and advances *s (no strtok). */
static char *next_item(char **s) {
    char *r = *s;
    if (!r || !*r) return NULL;
    char *c = strchr(r, ',');
    if (c) { *c = '\0'; *s = c + 1; } else { *s = r + strlen(r); }
    return r;
}

static int ends_with_domain(const char *host, const char *dom) {
    size_t lh = strlen(host), ld = strlen(dom);
    if (lh == ld) return strcmp(host, dom) == 0;
    return lh > ld && host[lh - ld - 1] == '.' && strcmp(host + lh - ld, dom) == 0;
}

static void check_brands(const char *host, Brand *brands, int nb, char *flags) {
    for (int i = 0; i < nb; i++) {
        char domains[256];
        snprintf(domains, sizeof domains, "%s", brands[i].domains);
        int official = 0;
        char *cur = domains, *d;
        while ((d = next_item(&cur)))
            if (ends_with_domain(host, d)) official = 1;
        if (official) continue;

        char names[128];
        snprintf(names, sizeof names, "%s", brands[i].names);
        int flagged = 0;
        char *ncur = names, *n;
        while (!flagged && (n = next_item(&ncur))) {
            size_t ln = strlen(n);
            const char *p = host;
            while (*p && !flagged) {
                while (*p && !isalpha((unsigned char)*p)) p++;
                char tok[64];
                size_t k = 0;
                while (isalpha((unsigned char)*p)) { if (k < 63) tok[k++] = *p; p++; }
                tok[k] = '\0';
                if (!k) break;
                char f[96];
                if (strcmp(tok, n) == 0 || (ln >= 4 && strstr(tok, n))) {
                    snprintf(f, sizeof f, "fake_brand:%s", n);
                    add_flag(flags, f);
                    flagged = 1;
                } else if (ln >= 5) {
                    int dist = levenshtein(tok, n);
                    if (dist >= 1 && dist <= (ln > 7 ? 2 : 1)) {
                        snprintf(f, sizeof f, "lookalike:%s", n);
                        add_flag(flags, f);
                        flagged = 1;
                    }
                }
            }
        }
    }
}

static void scan_token(char *tok, Brand *brands, int nb) {
    while (*tok && strchr("(<[\"'", *tok)) tok++;
    size_t n = strlen(tok);
    while (n && strchr(".,;:!?)>]\"'", tok[n - 1])) tok[--n] = '\0';
    if (n < 4 || n > 400) return;

    char low[512];
    for (size_t i = 0; i <= n; i++) low[i] = (char)tolower((unsigned char)tok[i]);

    const char *rest = low;
    int has_scheme = 0, http_only = 0;
    if (!strncmp(low, "https://", 8)) { rest = low + 8; has_scheme = 1; }
    else if (!strncmp(low, "http://", 7)) { rest = low + 7; has_scheme = 1; http_only = 1; }
    else if (!strncmp(low, "www.", 4)) has_scheme = 1;

    size_t alen = strcspn(rest, "/?#");
    char host[256];
    size_t hl = 0;
    int at = 0;
    for (size_t i = 0; i < alen; i++) {
        if (rest[i] == '@') { at = 1; hl = 0; continue; }
        if (hl < 255) host[hl++] = rest[i];
    }
    host[hl] = '\0';
    char *colon = strchr(host, ':');
    if (colon) *colon = '\0';
    if (!*host) return;

    int dots = 0, ip = 1;
    for (char *c = host; *c; c++) {
        if (*c == '.') dots++;
        else if (!isdigit((unsigned char)*c)) ip = 0;
    }
    ip = ip && dots == 3;

    const char *dot = strrchr(host, '.');
    if (!ip && !dot) return;
    const char *tld = dot ? dot + 1 : "";
    int shortener = in_list(host, SHORTENERS);
    int odd = in_list(tld, ODD_TLDS);
    int known_tld = odd || in_list(tld, COMMON_TLDS) || shortener;

    if (ip) { if (!has_scheme) return; }
    else if (!has_scheme && !known_tld) return;

    char flags[FLAGS_MAX] = "";
    if (ip) add_flag(flags, "ip_host");
    if (http_only) add_flag(flags, "http_only");
    if (at) add_flag(flags, "at_sign");
    if (strstr(host, "xn--")) add_flag(flags, "punycode");
    if (shortener) add_flag(flags, "shortener");
    if (odd) add_flag(flags, "odd_tld");
    int hy = 0;
    for (char *c = host; *c; c++) if (*c == '-') hy++;
    if (hy >= 3) add_flag(flags, "many_hyphens");
    if (strlen(host) > 40) add_flag(flags, "long_domain");
    if (!ip) check_brands(host, brands, nb, flags);

    printf("U\t%.120s\t%s\n", tok, flags[0] ? flags : "-");
}

int main(void) {
    static char line[TEXT_MAX + 8];
    static char text[TEXT_MAX];
    Brand brands[MAX_BRANDS];
    int nb = 0;
    text[0] = '\0';

    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == 'B' && line[1] == '\t' && nb < MAX_BRANDS) {
            char *names = line + 2;
            char *tab = strchr(names, '\t');
            if (!tab) continue;
            *tab = '\0';
            snprintf(brands[nb].names, sizeof brands[nb].names, "%s", names);
            snprintf(brands[nb].domains, sizeof brands[nb].domains, "%s", tab + 1);
            nb++;
        } else if (line[0] == 'T' && line[1] == '\t') {
            snprintf(text, sizeof text, "%s", line + 2);
        }
    }

    char *p = text;
    while (*p) {
        while (*p == ' ') p++;
        char *start = p;
        while (*p && *p != ' ') p++;
        if (*p) *p++ = '\0';
        if (*start) scan_token(start, brands, nb);
    }
    return 0;
}