#define _GNU_SOURCE
#include "hash.h"
#include "maps.h"
#include "util.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_running = 1;

static void on_signal(int sig) {
    (void)sig;
    g_running = 0;
}

typedef struct {
    pid_t target;
    int interval_ms;
    int jitter_ms;
    int show_maps_on_start;
    int heartbeat_timeout_ms;
    const char *heartbeat_file;
    char **spawn_argv;
    const char *target_log;
    int test_mode;
} guard_opts_t;

typedef struct {
    long long last_scan_ms;
    long long last_tick_ms;
    pid_t target;
    int timeout_ms;
    volatile sig_atomic_t *running;
} watchdog_ctx_t;

/* Simple string-key "seen" set to avoid logging the same anomaly every second. */
typedef struct {
    char **keys;
    size_t count;
    size_t cap;
} seen_t;

static void seen_init(seen_t *s) {
    if (!s) return;
    s->keys = NULL;
    s->count = 0;
    s->cap = 0;
}

static void seen_free(seen_t *s) {
    if (!s) return;
    for (size_t i = 0; i < s->count; i++) free(s->keys[i]);
    free(s->keys);
    s->keys = NULL;
    s->count = 0;
    s->cap = 0;
}

static int seen_contains(const seen_t *s, const char *key) {
    if (!s || !key) return 0;
    for (size_t i = 0; i < s->count; i++) {
        if (strcmp(s->keys[i], key) == 0) return 1;
    }
    return 0;
}

static int seen_add(seen_t *s, const char *key) {
    if (!s || !key || seen_contains(s, key)) return 0;
    if (s->count == s->cap) {
        size_t nc = s->cap == 0 ? 16 : s->cap * 2;
        char **n = (char **)realloc(s->keys, nc * sizeof(char *));
        if (!n) return -1;
        s->keys = n;
        s->cap = nc;
    }
    char *copy = strdup(key);
    if (!copy) return -1;
    s->keys[s->count++] = copy;
    return 0;
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "Usage: %s [options] (--pid <pid> | --spawn <cmd> [args...])\n"
            "  --pid <pid>            Target process PID to monitor\n"
            "  --spawn <cmd> [args..] Launch target as our child (needed on Yama ptrace_scope>=1)\n"
            "  --target-log PATH      Redirect spawned target stdout/stderr to this file\n"
            "  --interval-ms          Base scan interval (default 1000)\n"
            "  --jitter-ms            +/- random jitter added to interval (default 200)\n"
            "  --heartbeat-timeout-ms Warn if scan loop stalls longer than this (default 5000)\n"
            "  --heartbeat-file       Write CLOCK_MONOTONIC ms timestamp here each tick\n"
            "  --dump-maps            Print initial r-xp maps to stderr\n"
            "  --test-mode            Set PROC_GUARD_TEST_MODE=1 for spawned target (self-test only)\n",
            argv0);
}

static int parse_args(int argc, char **argv, guard_opts_t *opt) {
    if (!opt) return -1;
    memset(opt, 0, sizeof(*opt));
    opt->target = -1;
    opt->interval_ms = 1000;
    opt->jitter_ms = 200;
    opt->heartbeat_timeout_ms = 5000;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            char *end = NULL;
            errno = 0;
            long v = strtol(argv[++i], &end, 10);
            if (errno != 0 || !end || *end != '\0' || v <= 0) {
                fprintf(stderr, "Invalid --pid value\n");
                return -1;
            }
            opt->target = (pid_t)v;
        } else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
            opt->interval_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--jitter-ms") == 0 && i + 1 < argc) {
            opt->jitter_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--heartbeat-timeout-ms") == 0 && i + 1 < argc) {
            opt->heartbeat_timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--heartbeat-file") == 0 && i + 1 < argc) {
            opt->heartbeat_file = argv[++i];
        } else if (strcmp(argv[i], "--target-log") == 0 && i + 1 < argc) {
            opt->target_log = argv[++i];
        } else if (strcmp(argv[i], "--dump-maps") == 0) {
            opt->show_maps_on_start = 1;
        } else if (strcmp(argv[i], "--test-mode") == 0) {
            opt->test_mode = 1;
        } else if (strcmp(argv[i], "--spawn") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "--spawn requires a command\n");
                return -1;
            }
            opt->spawn_argv = &argv[i + 1];
            break; /* rest of argv belongs to the spawned command */
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            exit(0);
        } else {
            fprintf(stderr, "Unknown arg: %s\n", argv[i]);
            return -1;
        }
    }
    if (opt->target <= 0 && !opt->spawn_argv) {
        fprintf(stderr, "--pid or --spawn is required\n");
        return -1;
    }
    if (opt->target > 0 && opt->spawn_argv) {
        fprintf(stderr, "Use either --pid or --spawn, not both\n");
        return -1;
    }
    if (opt->interval_ms < 100) opt->interval_ms = 100;
    if (opt->jitter_ms < 0) opt->jitter_ms = 0;
    if (opt->heartbeat_timeout_ms < 500) opt->heartbeat_timeout_ms = 500;
    return 0;
}

static pid_t spawn_target(guard_opts_t *opt) {
    if (!opt || !opt->spawn_argv || !opt->spawn_argv[0]) return -1;
    int logfd = -1;
    if (opt->target_log) {
        logfd = open(opt->target_log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (logfd < 0) {
            perror("open(--target-log)");
            return -1;
        }
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        if (logfd >= 0) close(logfd);
        return -1;
    }
    if (pid == 0) {
        if (opt->test_mode) {
            setenv("PROC_GUARD_TEST_MODE", "1", 1);
        }
        if (logfd >= 0) {
            if (dup2(logfd, STDOUT_FILENO) < 0 || dup2(logfd, STDERR_FILENO) < 0) {
                _exit(127);
            }
            close(logfd);
        }
        execvp(opt->spawn_argv[0], opt->spawn_argv);
        perror("execvp");
        _exit(127);
    }
    if (logfd >= 0) close(logfd);
    return pid;
}

static int pid_alive(pid_t pid) {
    if (pid <= 0) return 0;
    if (kill(pid, 0) == 0) return 1;
    return (errno == EPERM) ? 1 : 0;
}

static void write_heartbeat_file(const char *path, long long ts_ms) {
    if (!path) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "%lld\n", ts_ms);
    fclose(f);
}

/* Separate watchdog thread: checks main-loop liveness and target liveness. */
static void *watchdog_thread(void *arg) {
    watchdog_ctx_t *ctx = (watchdog_ctx_t *)arg;
    if (!ctx) return NULL;
    int alerted = 0;
    while (*ctx->running) {
        long long now = pg_now_ms();
        long long delta = now - ctx->last_tick_ms;
        if (delta > ctx->timeout_ms) {
            if (!alerted) {
                char detail[160];
                snprintf(detail, sizeof(detail), "guard main loop stalled for %lld ms (threshold %d ms)",
                         delta, ctx->timeout_ms);
                pg_log_event(stdout, now, ctx->target, "HEARTBEAT_TIMEOUT", PG_SEV_HIGH, "-", detail);
                alerted = 1;
            }
        } else {
            alerted = 0;
        }
        pg_sleep_ms(250);
    }
    return NULL;
}

static void dump_exec_maps(const pg_map_list_t *maps) {
    fprintf(stderr, "---- initial executable maps ----\n");
    for (size_t i = 0; i < maps->count; i++) {
        const pg_map_region_t *r = &maps->items[i];
        if (!pg_region_is_exec(r)) continue;
        fprintf(stderr, "%lx-%lx %s %s\n", r->start, r->end, r->perms,
                r->pathname[0] ? r->pathname : "[anon]");
    }
    fprintf(stderr, "---------------------------------\n");
}

static void scan_rwx_regions(pid_t pid, const pg_map_list_t *maps, seen_t *seen) {
    long long ts = pg_now_ms();
    for (size_t i = 0; i < maps->count; i++) {
        const pg_map_region_t *r = &maps->items[i];
        if (!pg_region_is_rwx(r)) continue;
        char key[900];
        snprintf(key, sizeof(key), "rwx|%lx-%lx|%s", r->start, r->end,
                 r->pathname[0] ? r->pathname : "[anon]");
        if (seen_contains(seen, key)) continue;
        if (seen_add(seen, key) != 0) continue;

        char region[768];
        char detail[256];
        pg_region_format(r, region, sizeof(region));
        snprintf(detail, sizeof(detail), "anonymous=%s suspicious=rwx",
                 pg_region_is_anon(r) ? "yes" : "no");
        pg_log_event(stdout, ts, pid, "RWX_REGION", PG_SEV_HIGH, region, detail);
    }
}

static void check_tracer(pid_t pid, pid_t *last_tracer) {
    pid_t tracer = 0;
    if (pg_read_tracer_pid(pid, &tracer) != 0) {
        char detail[128];
        snprintf(detail, sizeof(detail), "could not read /proc/%ld/status", (long)pid);
        pg_log_event(stdout, pg_now_ms(), pid, "STATUS_READ_ERROR", PG_SEV_WARN, "-", detail);
        return;
    }
    if (tracer != 0 && tracer != *last_tracer) {
        char region[64];
        char detail[128];
        snprintf(region, sizeof(region), "tracer_pid=%ld", (long)tracer);
        snprintf(detail, sizeof(detail), "process is being traced (TracerPid=%ld)", (long)tracer);
        pg_log_event(stdout, pg_now_ms(), pid, "TRACER_DETECTED", PG_SEV_CRIT, region, detail);
    } else if (tracer == 0 && *last_tracer != 0) {
        pg_log_event(stdout, pg_now_ms(), pid, "TRACER_CLEARED", PG_SEV_INFO, "-", "TracerPid returned to 0");
    }
    *last_tracer = tracer;
}

/* Scan /proc/<pid>/fd for symlink targets. Flag notable descriptors once each. */
static void scan_fds(pid_t pid, seen_t *seen) {
    char dirpath[128];
    int n = snprintf(dirpath, sizeof(dirpath), "/proc/%ld/fd", (long)pid);
    if (n < 0 || (size_t)n >= sizeof(dirpath)) return;

    DIR *d = opendir(dirpath);
    if (!d) {
        char detail[128];
        snprintf(detail, sizeof(detail), "opendir failed: %s", strerror(errno));
        pg_log_event(stdout, pg_now_ms(), pid, "FD_SCAN_ERROR", PG_SEV_WARN, dirpath, detail);
        return;
    }

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char linkpath[1024];
        char target[PG_MAX_PATH];
        snprintf(linkpath, sizeof(linkpath), "%s/%s", dirpath, de->d_name);
        ssize_t r = readlink(linkpath, target, sizeof(target) - 1);
        if (r < 0) continue;
        target[r] = '\0';

        const char *event = NULL;
        const char *sev_region = NULL;
        if (strncmp(target, "memfd:", 6) == 0) {
            event = "FD_SUSPICIOUS_MEMFD";
        } else if (strstr(target, " (deleted)") != NULL) {
            event = "FD_DELETED";
        }
        if (!event) continue;

        char key[1024];
        snprintf(key, sizeof(key), "fd|%s|%s|%s", event, de->d_name, target);
        if (seen_contains(seen, key)) continue;
        if (seen_add(seen, key) != 0) continue;

        char region[300];
        snprintf(region, sizeof(region), "fd=%s", de->d_name);
        (void)sev_region;
        pg_log_event(stdout, pg_now_ms(), pid, event,
                     strcmp(event, "FD_SUSPICIOUS_MEMFD") == 0 ? PG_SEV_HIGH : PG_SEV_WARN,
                     region, target);
    }
    closedir(d);
}

static void check_ld_preload(pid_t pid, seen_t *seen) {
    char path[128];
    int n = snprintf(path, sizeof(path), "/proc/%ld/environ", (long)pid);
    if (n < 0 || (size_t)n >= sizeof(path)) return;
    FILE *f = fopen(path, "rb");
    if (!f) return; /* often permission denied; not fatal */

    char buf[8192];
    size_t r = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (r == 0) return;
    buf[r] = '\0';

    size_t i = 0;
    while (i < r) {
        const char *entry = buf + i;
        size_t len = strnlen(entry, r - i);
        if (strncmp(entry, "LD_PRELOAD=", 11) == 0 || strncmp(entry, "LD_AUDIT=", 9) == 0) {
            char key[64];
            snprintf(key, sizeof(key), "env|LD_PRELOAD");
            if (!seen_contains(seen, key) && seen_add(seen, key) == 0) {
                pg_log_event(stdout, pg_now_ms(), pid, "SUSPICIOUS_ENV", PG_SEV_HIGH, "environ", entry);
            }
        }
        i += len + 1;
    }
}

int main(int argc, char **argv) {
    guard_opts_t opt;
    if (parse_args(argc, argv, &opt) != 0) {
        usage(argv[0]);
        return 2;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) != 0 || sigaction(SIGTERM, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    int spawned = 0;
    if (opt.spawn_argv) {
        opt.target = spawn_target(&opt);
        if (opt.target <= 0) {
            pg_log_event(stdout, pg_now_ms(), -1, "SPAWN_ERROR", PG_SEV_CRIT, "-", "could not launch target");
            return 1;
        }
        spawned = 1;
        char detail[160];
        snprintf(detail, sizeof(detail), "spawned child pid=%ld", (long)opt.target);
        pg_log_event(stdout, pg_now_ms(), opt.target, "TARGET_SPAWNED", PG_SEV_INFO, "-", detail);
    }

    pg_log_event(stdout, pg_now_ms(), opt.target, "GUARD_START", PG_SEV_INFO, "-",
                 "monitoring started");

    if (!pid_alive(opt.target)) {
        pg_log_event(stdout, pg_now_ms(), opt.target, "TARGET_NOT_FOUND", PG_SEV_CRIT, "-",
                     "target pid not alive at start");
        return 1;
    }

    seen_t seen;
    seen_init(&seen);

    if (spawned) {
        pg_sleep_ms(150); /* give child time to exec before reading maps */
    }

    pg_map_list_t maps;
    if (pg_maps_parse(opt.target, &maps) != 0) {
        pg_log_event(stdout, pg_now_ms(), opt.target, "MAPS_PARSE_ERROR", PG_SEV_CRIT, "-",
                     "failed to parse initial /proc/<pid>/maps");
        seen_free(&seen);
        return 1;
    }
    if (opt.show_maps_on_start) {
        dump_exec_maps(&maps);
    }
    scan_rwx_regions(opt.target, &maps, &seen);
    check_ld_preload(opt.target, &seen);
    scan_fds(opt.target, &seen);

    pg_hash_table_t baseline;
    if (pg_hash_build(opt.target, &maps, &baseline) != 0) {
        pg_log_event(stdout, pg_now_ms(), opt.target, "BASELINE_ERROR", PG_SEV_CRIT, "-",
                     "failed to build baseline hash table");
        pg_map_list_free(&maps);
        seen_free(&seen);
        return 1;
    }
    {
        char detail[128];
        snprintf(detail, sizeof(detail), "executable_regions=%zu", baseline.count);
        pg_log_event(stdout, pg_now_ms(), opt.target, "BASELINE_OK", PG_SEV_INFO, "-", detail);
    }
    pg_map_list_free(&maps);

    pid_t last_tracer = 0;

    watchdog_ctx_t wctx;
    wctx.last_scan_ms = 0;
    wctx.last_tick_ms = pg_now_ms();
    wctx.target = opt.target;
    wctx.timeout_ms = opt.heartbeat_timeout_ms;
    wctx.running = &g_running;

    pthread_t wthread;
    if (pthread_create(&wthread, NULL, watchdog_thread, &wctx) != 0) {
        pg_log_event(stdout, pg_now_ms(), opt.target, "WATCHDOG_START_ERROR", PG_SEV_WARN, "-",
                     "could not start watchdog thread");
    }
    int have_watchdog = 1;

    while (g_running) {
        long long loop_start = pg_now_ms();

        if (spawned) {
            int st = 0;
            pid_t w = waitpid(opt.target, &st, WNOHANG);
            if (w == opt.target) {
                char detail[128];
                snprintf(detail, sizeof(detail), "child exited status=%d", st);
                pg_log_event(stdout, loop_start, opt.target, "TARGET_EXITED", PG_SEV_WARN, "-", detail);
                break;
            }
        }
        if (!pid_alive(opt.target)) {
            pg_log_event(stdout, loop_start, opt.target, "TARGET_EXITED", PG_SEV_WARN, "-",
                         "target process is no longer alive");
            break;
        }

        check_tracer(opt.target, &last_tracer);

        pg_map_list_t cur_maps;
        if (pg_maps_parse(opt.target, &cur_maps) != 0) {
            pg_log_event(stdout, pg_now_ms(), opt.target, "MAPS_PARSE_ERROR", PG_SEV_WARN, "-",
                         "failed to parse maps on scan");
        } else {
            scan_rwx_regions(opt.target, &cur_maps, &seen);
            scan_fds(opt.target, &seen);
            check_ld_preload(opt.target, &seen);

            pg_hash_table_t cur_hash;
            if (pg_hash_build(opt.target, &cur_maps, &cur_hash) != 0) {
                pg_log_event(stdout, pg_now_ms(), opt.target, "HASH_BUILD_ERROR", PG_SEV_WARN, "-",
                             "failed to hash current regions");
            } else {
                pg_hash_diff_and_log(opt.target, &baseline, &cur_hash);
                pg_hash_table_free(&baseline);
                baseline = cur_hash; /* take ownership (roll baseline forward) */
            }
            pg_map_list_free(&cur_maps);
        }

        long long loop_end = pg_now_ms();
        wctx.last_scan_ms = loop_end - loop_start;
        wctx.last_tick_ms = loop_end;
        write_heartbeat_file(opt.heartbeat_file, loop_end);

        char hb_detail[160];
        snprintf(hb_detail, sizeof(hb_detail), "scan_ms=%lld interval_ms=%d jitter_ms=%d",
                 wctx.last_scan_ms, opt.interval_ms, opt.jitter_ms);
        pg_log_event(stdout, loop_end, opt.target, "HEARTBEAT", PG_SEV_INFO, "-", hb_detail);

        int sleep_ms = pg_jitter_ms(opt.interval_ms, opt.jitter_ms);
        if (sleep_ms > wctx.last_scan_ms) sleep_ms -= (int)wctx.last_scan_ms;
        else sleep_ms = 0;
        pg_sleep_ms(sleep_ms);
    }

    if (have_watchdog) {
        g_running = 0;
        pthread_join(wthread, NULL);
    }
    pg_hash_table_free(&baseline);
    seen_free(&seen);
    pg_log_event(stdout, pg_now_ms(), opt.target, "GUARD_STOP", PG_SEV_INFO, "-", "monitoring stopped");
    return 0;
}
