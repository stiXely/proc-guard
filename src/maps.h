#ifndef PG_MAPS_H
#define PG_MAPS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "util.h"

typedef struct {
    unsigned long start;
    unsigned long end;
    char perms[5];
    unsigned long offset;
    char dev[32];
    unsigned long inode;
    char pathname[PG_MAX_PATH]; /* bos olabilir, anon/vdso vs icin */
} pg_map_region_t;

typedef struct {
    pg_map_region_t *items;
    size_t count;
    size_t cap;
} pg_map_list_t;

void pg_map_list_init(pg_map_list_t *l);
void pg_map_list_free(pg_map_list_t *l);
int  pg_map_list_push(pg_map_list_t *l, const pg_map_region_t *r);

int pg_maps_parse(pid_t pid, pg_map_list_t *out);

int pg_region_is_exec(const pg_map_region_t *r);
int pg_region_is_rwx(const pg_map_region_t *r);
int pg_region_is_anon(const pg_map_region_t *r);

void pg_region_format(const pg_map_region_t *r, char *buf, size_t buf_sz);

#endif
