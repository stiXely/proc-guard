#ifndef PG_HASH_H
#define PG_HASH_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "maps.h"

typedef struct {
    unsigned long start;
    unsigned long end;
    char perms[5];
    char pathname[PG_MAX_PATH];
    uint64_t fnv1a64;
    size_t bytes_read;
    int readable; /* /proc/pid/mem okuyamazsak 0 kaliyo */
} pg_region_hash_t;

typedef struct {
    pg_region_hash_t *items;
    size_t count;
    size_t cap;
} pg_hash_table_t;

void pg_hash_table_init(pg_hash_table_t *t);
void pg_hash_table_free(pg_hash_table_t *t);

int pg_hash_build(pid_t pid, const pg_map_list_t *maps, pg_hash_table_t *out);
void pg_hash_diff_and_log(pid_t pid, const pg_hash_table_t *old_t, const pg_hash_table_t *new_t);

#endif
