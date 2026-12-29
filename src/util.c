#define _GNU_SOURCE
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

const char *pg_sev_str(pg_severity_t sev) {
    switch (sev) {
        case PG_SEV_INFO: return "info";
        case PG_SEV_WARN: return "warn";
        case PG_SEV_HIGH: return "high";
        case PG_SEV_CRIT: return "crit";
        default: return "unknown";
    }
}

long long pg_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return -1;
    }
    return (long long)ts.tv_sec * 1000LL + (long long)ts.tv_nsec / 1000000LL;
}

void pg_sleep_ms(int ms) {
    if (ms <= 0) return;
    struct timespec req;
    req.tv_sec = ms / 1000;
    req.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
        /* signal gelirse kalan sureyle devam */
    }
}

static unsigned int rng_state = 0;

int pg_jitter_ms(int base_ms, int jitter_ms) {
    if (jitter_ms <= 0) return base_ms;

    if (rng_state == 0) {
        /* ilk seed biraz dandik ama idare eder */
        unsigned int seed = (unsigned int)getpid() ^ (unsigned int)time(NULL);
        rng_state = seed ? seed : 2463534242u;
    }

    unsigned int x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;

    int span = 2 * jitter_ms + 1;
    int delta = (int)(x % (unsigned int)span) - jitter_ms;
    int v = base_ms + delta;
    if (v < 0) return 0;
    return v;
}

int pg_read_file_all(const char *path, char **out_buf, size_t *out_len) {
    if (!path || !out_buf || !out_len) return -1;
    *out_buf = NULL;
    *out_len = 0;

    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return -1;
    }
    rewind(f);

    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return -1;
    }

    size_t n = fread(buf, 1, (size_t)sz, f);
    if (ferror(f)) {
        free(buf);
        fclose(f);
        return -1;
    }
    buf[n] = '\0';
    fclose(f);

    *out_buf = buf;
    *out_len = n;
    return 0;
}

int pg_read_file_lines(const char *path, int (*cb)(const char *line, void *ud), void *ud) {
    if (!path || !cb) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, f)) != -1) {
        (void)n;
        int rc = cb(line, ud);
        if (rc != 0) {
            free(line);
            fclose(f);
            return rc;
        }
    }
    free(line);

    if (ferror(f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

void pg_copy_str(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_sz) len = dst_sz - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

void pg_json_escape(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }

    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= dst_sz) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 2 >= dst_sz) break;
            dst[j++] = '\\'; dst[j++] = 'n';
        } else if (c == '\r') {
            if (j + 2 >= dst_sz) break;
            dst[j++] = '\\'; dst[j++] = 'r';
        } else if (c == '\t') {
            if (j + 2 >= dst_sz) break;
            dst[j++] = '\\'; dst[j++] = 't';
        } else if (isprint(c)) {
            dst[j++] = (char)c;
        } else {
            /* kontrol karakterlerini yok sayiyorum */
        }
    }
    dst[j] = '\0';
}

void pg_log_event(FILE *out, long long ts_ms, pid_t pid, const char *event,
                  pg_severity_t sev, const char *region, const char *detail) {
    if (!out) out = stdout;

    char e_event[128];
    char e_region[256];
    char e_detail[512];

    pg_json_escape(event ? event : "", e_event, sizeof(e_event));
    pg_json_escape(region ? region : "", e_region, sizeof(e_region));
    pg_json_escape(detail ? detail : "", e_detail, sizeof(e_detail));

    fprintf(out,
            "{\"ts_ms\":%lld,\"pid\":%ld,\"event\":\"%s\",\"severity\":\"%s\",\"region\":\"%s\",\"detail\":\"%s\"}\n",
            ts_ms, (long)pid, e_event, pg_sev_str(sev), e_region, e_detail);
    fflush(out);
}

int pg_read_status_u64(const char *path, const char *key, unsigned long long *out) {
    if (!path || !key || !out) return -1;

    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char *line = NULL;
    size_t cap = 0;
    int found = 0;
    size_t klen = strlen(key);

    while (getline(&line, &cap, f) != -1) {
        if (strncmp(line, key, klen) == 0 && line[klen] == ':') {
            const char *p = line + klen + 1;
            while (*p == ' ' || *p == '\t') p++;
            char *end = NULL;
            errno = 0;
            unsigned long long v = strtoull(p, &end, 10);
            if (errno != 0 || end == p) {
                free(line);
                fclose(f);
                return -1;
            }
            *out = v;
            found = 1;
            break;
        }
    }

    free(line);
    fclose(f);
    return found ? 0 : -1;
}

int pg_read_tracer_pid(pid_t pid, pid_t *out_tracer) {
    if (!out_tracer) return -1;
    char path[128];
    int n = snprintf(path, sizeof(path), "/proc/%ld/status", (long)pid);
    if (n < 0 || (size_t)n >= sizeof(path)) return -1;

    unsigned long long v = 0;
    if (pg_read_status_u64(path, "TracerPid", &v) != 0) return -1;

    *out_tracer = (pid_t)v;
    return 0;
}
