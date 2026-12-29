#define _GNU_SOURCE
#include "maps.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void pg_map_list_init(pg_map_list_t *l) {
    if (!l) return;
    l->items = NULL;
    l->count = 0;
    l->cap = 0;
}

void pg_map_list_free(pg_map_list_t *l) {
    if (!l) return;
    free(l->items);
    l->items = NULL;
    l->count = 0;
    l->cap = 0;
}

int pg_map_list_push(pg_map_list_t *l, const pg_map_region_t *r) {
    if (!l || !r) return -1;

    if (l->count == l->cap) {
        size_t new_cap = (l->cap == 0) ? 32 : l->cap * 2;
        pg_map_region_t *n = (pg_map_region_t *)realloc(l->items, new_cap * sizeof(pg_map_region_t));
        if (!n) return -1;
        l->items = n;
        l->cap = new_cap;
    }

    l->items[l->count++] = *r;
    return 0;
}

int pg_region_is_exec(const pg_map_region_t *r) {
    if (!r) return 0;
    return (r->perms[2] == 'x');
}

int pg_region_is_rwx(const pg_map_region_t *r) {
    if (!r) return 0;
    return (r->perms[0] == 'r' && r->perms[1] == 'w' && r->perms[2] == 'x');
}

int pg_region_is_anon(const pg_map_region_t *r) {
    if (!r) return 1;
    return r->pathname[0] == '\0';
}

void pg_region_format(const pg_map_region_t *r, char *buf, size_t buf_sz) {
    if (!buf || buf_sz == 0) return;
    if (!r) {
        buf[0] = '\0';
        return;
    }
    const char *name = r->pathname[0] ? r->pathname : "[anon]";
    snprintf(buf, buf_sz, "%lx-%lx %s %s", r->start, r->end, r->perms, name);
}

static int parse_maps_line(const char *line, pg_map_region_t *out) {
    if (!line || !out) return -1;
    memset(out, 0, sizeof(*out));

    char perms[8] = {0};
    char dev[64] = {0};
    unsigned long offset = 0;
    unsigned long inode = 0;
    unsigned long start = 0;
    unsigned long end = 0;
    int consumed = 0;

    /* format: start-end perms offset dev inode pathname */
    int n = sscanf(line, "%lx-%lx %7s %lx %63s %lu%n",
                   &start, &end, perms, &offset, dev, &inode, &consumed);
    if (n < 6) {
        return -1;
    }

    out->start = start;
    out->end = end;
    pg_copy_str(out->perms, sizeof(out->perms), perms);
    out->offset = offset;
    pg_copy_str(out->dev, sizeof(out->dev), dev);
    out->inode = inode;

    const char *rest = line + consumed;
    while (*rest == ' ' || *rest == '\t') rest++;

    size_t len = strlen(rest);
    while (len > 0 && (rest[len - 1] == '\n' || rest[len - 1] == '\r')) {
        len--;
    }

    if (len >= sizeof(out->pathname)) {
        len = sizeof(out->pathname) - 1;
    }
    if (len > 0) {
        memcpy(out->pathname, rest, len);
    }
    out->pathname[len] = '\0';

    return 0;
}

int pg_maps_parse(pid_t pid, pg_map_list_t *out) {
    if (!out) return -1;
    pg_map_list_init(out);

    char path[128];
    int n = snprintf(path, sizeof(path), "/proc/%ld/maps", (long)pid);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }

    FILE *f = fopen(path, "r");
    if (!f) {
        return -1;
    }

    char *line = NULL;
    size_t cap = 0;
    ssize_t r;
    while ((r = getline(&line, &cap, f)) != -1) {
        (void)r;
        pg_map_region_t reg;
        if (parse_maps_line(line, &reg) != 0) {
            /* bozuk satir olursa geciyorum, maps bazen garip olabiliyo */
            continue;
        }
        if (pg_map_list_push(out, &reg) != 0) {
            free(line);
            fclose(f);
            pg_map_list_free(out);
            return -1;
        }
    }

    free(line);
    if (ferror(f)) {
        fclose(f);
        pg_map_list_free(out);
        return -1;
    }
    fclose(f);
    return 0;
}
