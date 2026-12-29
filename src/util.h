#ifndef PG_UTIL_H
#define PG_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#define PG_MAX_PATH 512
#define PG_MAX_LINE 1024

typedef enum {
    PG_SEV_INFO = 0,
    PG_SEV_WARN = 1,
    PG_SEV_HIGH = 2,
    PG_SEV_CRIT = 3
} pg_severity_t;

const char *pg_sev_str(pg_severity_t sev);

long long pg_now_ms(void);
void pg_sleep_ms(int ms);
int pg_jitter_ms(int base_ms, int jitter_ms);

int pg_read_file_all(const char *path, char **out_buf, size_t *out_len);
int pg_read_file_lines(const char *path, int (*cb)(const char *line, void *ud), void *ud);

void pg_log_event(FILE *out, long long ts_ms, pid_t pid, const char *event,
                  pg_severity_t sev, const char *region, const char *detail);

void pg_json_escape(const char *src, char *dst, size_t dst_sz);
void pg_copy_str(char *dst, size_t dst_sz, const char *src);

int pg_read_status_u64(const char *path, const char *key, unsigned long long *out);
int pg_read_tracer_pid(pid_t pid, pid_t *out_tracer);

#endif
