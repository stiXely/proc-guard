#define _GNU_SOURCE
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

/* guard bu sembolun ilk byte'ini degistiriyor senaryoda */
__asm__(
    ".globl pg_patch_site\n"
    ".type pg_patch_site, @function\n"
    "pg_patch_site:\n"
    "    .byte 0x90\n"
    "    ret\n"
    ".size pg_patch_site, .-pg_patch_site\n"
);
extern unsigned char pg_patch_site[];

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_patch_req = 0;
static volatile sig_atomic_t g_mmap_req = 0;
static volatile unsigned long long g_counter = 0;

static int g_patched = 0;
static unsigned char g_orig_byte = 0;
static unsigned char g_patch_byte = 0;
static void *g_target_page = NULL;
static void *g_anon_rwx = NULL;

static void on_signal(int sig) {
    if (sig == SIGUSR1) {
        g_patch_req = 1;
        return;
    }
    if (sig == SIGUSR2) {
        g_mmap_req = 1;
        return;
    }
    g_running = 0;
}

/* optimize edilip kaybolmasin diye ayri fonksiyon */
__attribute__((noinline))
static unsigned long long target_work(unsigned long long x) {
    x = x * 6364136223846793005ULL + 1ULL;
    return x;
}

static void apply_self_patch(void) {
    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) {
        printf("target: patch failed (sysconf)\n");
        return;
    }

    void *addr = (void *)&pg_patch_site[0];
    void *page = (void *)((uintptr_t)addr & ~((uintptr_t)page_sz - 1));

    if (!g_patched) {
        if (mprotect(page, (size_t)page_sz, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            perror("target: mprotect");
            return;
        }
        g_target_page = page;
        g_orig_byte = *(unsigned char *)addr;
        g_patch_byte = (unsigned char)(g_orig_byte ^ 0x01); /* 0x90 -> 0x91 */

        memcpy(addr, &g_patch_byte, 1);
        g_patched = 1;
        printf("target: self-patch applied at %p (first byte %02x -> %02x)\n",
               addr, g_orig_byte, g_patch_byte);
    } else {
        memcpy(addr, &g_orig_byte, 1);
        g_patched = 0;
        printf("target: self-patch restored (%02x)\n", g_orig_byte);

        if (g_target_page) {
            if (mprotect(g_target_page, (size_t)page_sz, PROT_READ | PROT_EXEC) != 0) {
                perror("target: mprotect restore");
            }
            g_target_page = NULL;
        }
    }
}

static void toggle_anon_rwx(void) {
    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) return;

    if (g_anon_rwx == NULL) {
        void *p = mmap(NULL, (size_t)page_sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            perror("target: mmap anon rwx");
            return;
        }

        /* nop; ret */
        unsigned char code[2] = {0x90, 0xc3};
        memcpy(p, code, sizeof(code));
        g_anon_rwx = p;
        printf("target: anonymous RWX mmap at %p\n", p);
    } else {
        if (munmap(g_anon_rwx, (size_t)page_sz) != 0) {
            perror("target: munmap");
            return;
        }
        printf("target: anonymous RWX munmap done\n");
        g_anon_rwx = NULL;
    }
}

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);

    if (sigaction(SIGTERM, &sa, NULL) != 0) {
        perror("sigaction(SIGTERM)");
        return 1;
    }
    if (sigaction(SIGINT, &sa, NULL) != 0) {
        perror("sigaction(SIGINT)");
        return 1;
    }
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        perror("sigaction(SIGUSR1)");
        return 1;
    }
    if (sigaction(SIGUSR2, &sa, NULL) != 0) {
        perror("sigaction(SIGUSR2)");
        return 1;
    }

    setvbuf(stdout, NULL, _IOLBF, 0);

    /*
     * Not: bu sadece kendi self-test senaryosu icin.
     * Normalde hedef surec boyle bir izin vermemeli.
     */
    const char *test_mode = getenv("PROC_GUARD_TEST_MODE");
    if (test_mode && strcmp(test_mode, "1") == 0) {
        if (prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0) == 0) {
            printf("target: test_mode=1 PR_SET_PTRACER_ANY enabled\n");
        }
    }

    unsigned long long v = 1;
    printf("target: pid=%ld\n", (long)getpid());
    printf("target: target_work_addr=0x%" PRIxPTR "\n", (uintptr_t)&target_work);
    printf("target: pg_patch_site_addr=%p\n", (void *)&pg_patch_site[0]);
    printf("target: ready (SIGUSR1=self-patch/restore, SIGUSR2=anon RWX mmap/munmap)\n");

    while (g_running) {
        if (g_patch_req) {
            g_patch_req = 0;
            apply_self_patch();
        }
        if (g_mmap_req) {
            g_mmap_req = 0;
            toggle_anon_rwx();
        }

        v = target_work(v);
        g_counter++;

        if ((g_counter % 20000000ULL) == 0ULL) {
            printf("target: tick counter=%llu value=%llu\n", g_counter, v);
        }

        if ((g_counter % 5000000ULL) == 0ULL) {
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = 10000000L;
            nanosleep(&ts, NULL);
        }
    }

    printf("target: exiting counter=%llu\n", g_counter);
    return 0;
}
