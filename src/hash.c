#define _GNU_SOURCE
#include "hash.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint64_t FNV_OFFSET = 14695981039346656037ULL;
static const uint64_t FNV_PRIME  = 1099511628211ULL;

static uint64_t fnv1a64(const unsigned char *data, size_t len, uint64_t seed) {
    uint64_t h = seed;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= FNV_PRIME;
    }
    return h;
}

void pg_hash_table_init(pg_hash_table_t *t) {
    if (!t) return;
    t->items = NULL;
    t->count = 0;
    t->cap = 0;
}

void pg_hash_table_free(pg_hash_table_t *t) {
    if (!t) return;
    free(t->items);
    t->items = NULL;
    t->count = 0;
    t->cap = 0;
}

static int hash_table_push(pg_hash_table_t *t, const pg_region_hash_t *h) {
    if (!t || !h) return -1;
    if (t->count == t->cap) {
        size_t nc = (t->cap == 0) ? 32 : t->cap * 2;
        pg_region_hash_t *n = (pg_region_hash_t *)realloc(t->items, nc * sizeof(pg_region_hash_t));
        if (!n) return -1;
        t->items = n;
        t->cap = nc;
    }
    t->items[t->count++] = *h;
    return 0;
}

static int hash_region_from_mem(int memfd, const pg_map_region_t *r, pg_region_hash_t *out) {
    if (memfd < 0 || !r || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->start = r->start;
    out->end = r->end;
    pg_copy_str(out->perms, sizeof(out->perms), r->perms);
    pg_copy_str(out->pathname, sizeof(out->pathname), r->pathname);
    out->fnv1a64 = FNV_OFFSET;
    out->bytes_read = 0;
    out->readable = 0;

    if (r->end <= r->start) {
        return 0;
    }

    size_t total = (size_t)(r->end - r->start);
    unsigned char buf[4096];
    size_t off = 0;
    int any = 0;

    while (off < total) {
        size_t chunk = total - off;
        if (chunk > sizeof(buf)) chunk = sizeof(buf);

        ssize_t n = pread(memfd, buf, chunk, (off_t)(r->start + off));
        if (n < 0) {
            /* bazi sayfalarda okunamiyor, burada kesip eldekiyle devam edicem */
            break;
        }
        if (n == 0) break;

        out->fnv1a64 = fnv1a64(buf, (size_t)n, out->fnv1a64);
        out->bytes_read += (size_t)n;
        off += (size_t)n;
        any = 1;
    }

    out->readable = any ? 1 : 0;
    return 0;
}

int pg_hash_build(pid_t pid, const pg_map_list_t *maps, pg_hash_table_t *out) {
    if (!maps || !out) return -1;
    pg_hash_table_init(out);

    char mempath[128];
    int n = snprintf(mempath, sizeof(mempath), "/proc/%ld/mem", (long)pid);
    if (n < 0 || (size_t)n >= sizeof(mempath)) {
        return -1;
    }

    int memfd = open(mempath, O_RDONLY | O_CLOEXEC);
    if (memfd < 0) {
        return -1;
    }

    for (size_t i = 0; i < maps->count; i++) {
        const pg_map_region_t *r = &maps->items[i];
        if (!pg_region_is_exec(r)) continue;

        pg_region_hash_t h;
        if (hash_region_from_mem(memfd, r, &h) != 0) {
            close(memfd);
            pg_hash_table_free(out);
            return -1;
        }
        if (hash_table_push(out, &h) != 0) {
            close(memfd);
            pg_hash_table_free(out);
            return -1;
        }
    }

    close(memfd);
    return 0;
}

static const pg_region_hash_t *find_region(const pg_hash_table_t *t,
                                           unsigned long start, unsigned long end,
                                           const char *pathname) {
    if (!t) return NULL;
    for (size_t i = 0; i < t->count; i++) {
        const pg_region_hash_t *h = &t->items[i];
        if (h->start == start && h->end == end && strcmp(h->pathname, pathname) == 0) {
            return h;
        }
    }
    return NULL;
}

void pg_hash_diff_and_log(pid_t pid, const pg_hash_table_t *old_t, const pg_hash_table_t *new_t) {
    if (!old_t || !new_t) return;

    long long ts = pg_now_ms();
    char region[768];
    char detail[512];

    for (size_t i = 0; i < old_t->count; i++) {
        const pg_region_hash_t *o = &old_t->items[i];
        const pg_region_hash_t *nv = find_region(new_t, o->start, o->end, o->pathname);
        const char *name = o->pathname[0] ? o->pathname : "[anon]";

        snprintf(region, sizeof(region), "%lx-%lx %s %s", o->start, o->end, o->perms, name);

        if (!nv) {
            snprintf(detail, sizeof(detail), "executable region disappeared");
            pg_log_event(stdout, ts, pid, "MAP_REMOVED", PG_SEV_WARN, region, detail);
            continue;
        }

        if (strcmp(o->perms, nv->perms) != 0) {
            snprintf(detail, sizeof(detail), "permissions changed %s -> %s", o->perms, nv->perms);
            pg_log_event(stdout, ts, pid, "PERMS_CHANGED", PG_SEV_HIGH, region, detail);
        }

        if (o->readable && nv->readable && o->bytes_read == nv->bytes_read && o->fnv1a64 != nv->fnv1a64) {
            snprintf(detail, sizeof(detail),
                     "hash changed old=%016" PRIx64 " new=%016" PRIx64 " bytes=%zu perms=%s->%s",
                     o->fnv1a64, nv->fnv1a64, nv->bytes_read, o->perms, nv->perms);
            pg_log_event(stdout, ts, pid, "HASH_CHANGED", PG_SEV_CRIT, region, detail);
        } else if (o->readable != nv->readable || o->bytes_read != nv->bytes_read) {
            snprintf(detail, sizeof(detail),
                     "readable/size changed %d->%d bytes %zu->%zu",
                     o->readable, nv->readable, o->bytes_read, nv->bytes_read);
            pg_log_event(stdout, ts, pid, "REGION_READ_CHANGED", PG_SEV_WARN, region, detail);
        }
    }

    for (size_t i = 0; i < new_t->count; i++) {
        const pg_region_hash_t *nv = &new_t->items[i];
        const pg_region_hash_t *o = find_region(old_t, nv->start, nv->end, nv->pathname);
        if (!o) {
            snprintf(region, sizeof(region), "%lx-%lx %s %s",
                     nv->start, nv->end, nv->perms, nv->pathname[0] ? nv->pathname : "[anon]");
            snprintf(detail, sizeof(detail), "new executable region bytes=%zu hash=%016" PRIx64,
                     nv->bytes_read, nv->fnv1a64);
            pg_log_event(stdout, ts, pid, "MAP_ADDED", PG_SEV_WARN, region, detail);
        }
    }
}
