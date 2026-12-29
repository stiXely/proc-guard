#define _GNU_SOURCE
/*
 * redteam self-test araci
 *
 * Bu dosya sadece kendi actigimiz target/guard surecleri uzerinde test icin.
 * Baska sureclere karsi kullanmak icin degil.
 */

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static void usage(const char *argv0) {
    fprintf(stderr,
            "Usage:\n"
            "  %s A --target-pid <pid> --addr <hex_addr>   # patch 1 byte in target (self-test)\n"
            "  %s B --target-pid <pid> --addr <hex_addr>   # passive read via process_vm_readv\n"
            "  %s C --guard-pid <pid>                       # SIGSTOP guard (freeze watchdog)\n"
            "\n"
            "Not: sadece kendi actigin proseslerde dene.\n",
            argv0, argv0, argv0);
}

static int parse_pid(const char *s, pid_t *out) {
    if (!s || !out) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v <= 0) return -1;
    *out = (pid_t)v;
    return 0;
}

static int parse_addr(const char *s, unsigned long long *out) {
    if (!s || !out) return -1;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 16);
    if (errno != 0 || !end || *end != '\0') return -1;
    *out = v;
    return 0;
}

static int scenario_a(pid_t target, unsigned long long addr) {
    printf("[A] attaching to target pid=%ld addr=0x%llx\n", (long)target, addr);
    printf("[A] (self-test) ptrace attach + /proc/pid/mem uzerinden 1 byte degistiriyoruz\n");

    if (ptrace(PTRACE_ATTACH, target, NULL, NULL) != 0) {
        perror("[A] ptrace attach");
        return 1;
    }

    int status = 0;
    if (waitpid(target, &status, 0) < 0) {
        perror("[A] waitpid");
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }
    if (!WIFSTOPPED(status)) {
        fprintf(stderr, "[A] target stop olmadi\n");
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }

    char mempath[128];
    snprintf(mempath, sizeof(mempath), "/proc/%ld/mem", (long)target);
    int fd = open(mempath, O_RDWR);
    if (fd < 0) {
        perror("[A] open /proc/pid/mem");
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }

    unsigned char orig = 0;
    ssize_t n = pread(fd, &orig, 1, (off_t)addr);
    if (n != 1) {
        perror("[A] pread");
        close(fd);
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }

    unsigned char patched = (unsigned char)(orig ^ 0x90);
    if (patched == orig) patched = (unsigned char)(orig ^ 0x01);

    n = pwrite(fd, &patched, 1, (off_t)addr);
    if (n != 1) {
        perror("[A] pwrite");
        close(fd);
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }

    printf("[A] patched 1 byte: 0x%02x -> 0x%02x\n", orig, patched);
    printf("[A] guard HASH_CHANGED/PERMS_CHANGED gorebilmeli\n");
    sleep(3);

    /* geri aliyoruz, hedefi bozmayalim */
    n = pwrite(fd, &orig, 1, (off_t)addr);
    if (n != 1) {
        perror("[A] restore pwrite");
    } else {
        printf("[A] restored byte 0x%02x\n", orig);
    }

    close(fd);
    if (ptrace(PTRACE_DETACH, target, NULL, NULL) != 0) {
        perror("[A] ptrace detach");
        return 1;
    }

    printf("[A] detached\n");
    return 0;
}

static int scenario_b(pid_t target, unsigned long long addr) {
    printf("[B] passive read via process_vm_readv pid=%ld addr=0x%llx\n", (long)target, addr);

    unsigned char buf[64];
    struct iovec local;
    struct iovec remote;

    local.iov_base = buf;
    local.iov_len = sizeof(buf);
    remote.iov_base = (void *)(uintptr_t)addr;
    remote.iov_len = sizeof(buf);

    ssize_t n = process_vm_readv(target, &local, 1, &remote, 1, 0);
    if (n < 0) {
        perror("[B] process_vm_readv");
        return 1;
    }

    printf("[B] read %zd bytes. first bytes:", n);
    for (ssize_t i = 0; i < n && i < 16; i++) {
        printf(" %02x", buf[i]);
    }
    printf("\n");
    printf("[B] note: icerik degismedigi icin hash degismemeli\n");
    return 0;
}

static int scenario_c(pid_t guard_pid) {
    printf("[C] sending SIGSTOP to guard pid=%ld\n", (long)guard_pid);
    if (kill(guard_pid, SIGSTOP) != 0) {
        perror("[C] kill(SIGSTOP)");
        return 1;
    }
    printf("[C] guard stopped. heartbeat dusmesi beklenir.\n");
    printf("[C] devam ettirmek icin: kill -CONT %ld\n", (long)guard_pid);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }

    char mode = argv[1][0];
    pid_t target = -1;
    pid_t guard_pid = -1;
    unsigned long long addr = 0;
    int have_addr = 0;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--target-pid") == 0 && i + 1 < argc) {
            if (parse_pid(argv[++i], &target) != 0) {
                fprintf(stderr, "bad --target-pid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--guard-pid") == 0 && i + 1 < argc) {
            if (parse_pid(argv[++i], &guard_pid) != 0) {
                fprintf(stderr, "bad --guard-pid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--addr") == 0 && i + 1 < argc) {
            if (parse_addr(argv[++i], &addr) != 0) {
                fprintf(stderr, "bad --addr (hex)\n");
                return 2;
            }
            have_addr = 1;
        } else {
            fprintf(stderr, "Unknown arg: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (mode == 'A') {
        if (target <= 0 || !have_addr) { usage(argv[0]); return 2; }
        return scenario_a(target, addr);
    }
    if (mode == 'B') {
        if (target <= 0 || !have_addr) { usage(argv[0]); return 2; }
        return scenario_b(target, addr);
    }
    if (mode == 'C') {
        if (guard_pid <= 0) { usage(argv[0]); return 2; }
        return scenario_c(guard_pid);
    }

    usage(argv[0]);
    return 2;
}
