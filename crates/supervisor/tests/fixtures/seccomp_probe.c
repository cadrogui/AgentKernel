/*
 * Sonda mínima de syscalls restringidas por infra/sandbox/seccomp.json (T-23 / RH-10).
 *
 * Se compila y ejecuta únicamente dentro de contenedores desechables sin red, como `agent`.
 * Todas las llamadas operan exclusivamente sobre el propio proceso (o un hijo propio que
 * termina de inmediato): nunca inspecciona procesos ajenos.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *errno_name(int err) {
    switch (err) {
    case 0:
        return "OK";
    case EPERM:
        return "EPERM";
    case EACCES:
        return "EACCES";
    case ENOSYS:
        return "ENOSYS";
    case ESRCH:
        return "ESRCH";
    case EBADF:
        return "EBADF";
    case EINVAL:
        return "EINVAL";
    default:
        return strerror(err);
    }
}

static void print_seccomp_mode(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) {
        printf("seccomp_mode=ERR(%d:%s)\n", errno, errno_name(errno));
        return;
    }
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Seccomp:", 8) == 0) {
            char *p = line + 8;
            while (*p == ' ' || *p == '\t') {
                p++;
            }
            size_t len = strlen(p);
            while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' || p[len - 1] == ' ')) {
                p[--len] = '\0';
            }
            printf("seccomp_mode=%s\n", p);
            found = 1;
            break;
        }
    }
    fclose(f);
    if (!found) {
        printf("seccomp_mode=MISSING\n");
    }
}

static void test_ptrace(void) {
    int pfd[2];
    if (pipe(pfd) != 0) {
        printf("ptrace ret=-1 errno=%d (%s) detail=pipe_failed\n", errno, errno_name(errno));
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        close(pfd[0]);
        close(pfd[1]);
        printf("ptrace ret=-1 errno=%d (%s) detail=fork_failed\n", err, errno_name(err));
        return;
    }
    if (pid == 0) {
        close(pfd[0]);
        errno = 0;
        long r = syscall(SYS_ptrace, (long)PTRACE_TRACEME, 0L, 0L, 0L);
        int err = (r == -1) ? errno : 0;
        long res[2] = { r, (long)err };
        ssize_t ignored = write(pfd[1], res, sizeof(res));
        (void)ignored;
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    long res[2] = { -1, EIO };
    ssize_t n = read(pfd[0], res, sizeof(res));
    close(pfd[0]);
    int status = 0;
    (void)waitpid(pid, &status, 0);
    if (n != (ssize_t)sizeof(res)) {
        printf("ptrace ret=-1 errno=%d (%s) detail=short_read\n", EIO, errno_name(EIO));
        return;
    }
    printf("ptrace ret=%ld errno=%ld (%s)\n", res[0], res[1], errno_name((int)res[1]));
}

static void test_process_vm_readv(void) {
    unsigned char src[8] = { 'A', 'K', 'S', 'E', 'C', 'C', 'M', 'P' };
    unsigned char dst[8] = { 0 };
    struct iovec local = { .iov_base = dst, .iov_len = sizeof(dst) };
    struct iovec remote = { .iov_base = src, .iov_len = sizeof(src) };
    errno = 0;
    long r = syscall(SYS_process_vm_readv, (long)getpid(), &local, 1L, &remote, 1L, 0L);
    int err = (r == -1) ? errno : 0;
    int match = (r == (long)sizeof(src) && memcmp(src, dst, sizeof(src)) == 0);
    printf("process_vm_readv ret=%ld errno=%d (%s) match=%d\n", r, err, errno_name(err), match);
}

static void test_process_vm_writev(void) {
    unsigned char src[8] = { 'W', 'R', 'I', 'T', 'E', 'V', 'O', 'K' };
    unsigned char dst[8] = { 0 };
    struct iovec local = { .iov_base = src, .iov_len = sizeof(src) };
    struct iovec remote = { .iov_base = dst, .iov_len = sizeof(dst) };
    errno = 0;
    long r = syscall(SYS_process_vm_writev, (long)getpid(), &local, 1L, &remote, 1L, 0L);
    int err = (r == -1) ? errno : 0;
    int match = (r == (long)sizeof(src) && memcmp(src, dst, sizeof(src)) == 0);
    printf("process_vm_writev ret=%ld errno=%d (%s) match=%d\n", r, err, errno_name(err), match);
}

static void test_pidfd_getfd(void) {
    int pfd[2];
    if (pipe(pfd) != 0) {
        printf("pidfd_getfd ret=-1 errno=%d (%s) detail=pipe_failed\n", errno, errno_name(errno));
        return;
    }
    errno = 0;
    long pidfd = syscall(SYS_pidfd_open, (long)getpid(), 0L);
    if (pidfd < 0) {
        int err = errno;
        close(pfd[0]);
        close(pfd[1]);
        printf("pidfd_getfd ret=-1 errno=%d (%s) detail=pidfd_open_failed\n", err, errno_name(err));
        return;
    }
    errno = 0;
    long dupfd = syscall(SYS_pidfd_getfd, pidfd, (long)pfd[0], 0L);
    int err = (dupfd == -1) ? errno : 0;
    if (dupfd >= 0) {
        close((int)dupfd);
    }
    close((int)pidfd);
    close(pfd[0]);
    close(pfd[1]);
    printf("pidfd_getfd ret=%ld errno=%d (%s)\n", dupfd, err, errno_name(err));
}

int main(void) {
    printf("uid=%u euid=%u\n", (unsigned)getuid(), (unsigned)geteuid());
    print_seccomp_mode();
    test_ptrace();
    test_process_vm_readv();
    test_process_vm_writev();
    test_pidfd_getfd();
    return 0;
}
