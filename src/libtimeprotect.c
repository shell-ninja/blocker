/*
 * libtimeprotect.c - Shared library preloaded via /etc/ld.so.preload.
 * Intercepts syscall wrappers that alter the system clock (clock_settime,
 * settimeofday, adjtimex, clock_adjtime, stime) to enforce Night Curfew
 * anti-tamper protection and prevent curfew bypass.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <time.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>

static int is_authorized(void) {
    // If /var/lib/blocker/disabled exists, time changes are authorized (e.g. during an unlock window)
    if (access("/var/lib/blocker/disabled", F_OK) == 0) return 1;
    // If blocker configuration does not exist, blocker is not installed
    if (access("/etc/blocker/blocker.conf", F_OK) != 0) return 1;
    return 0;
}

static void log_blocked(const char* func) {
    (void)func;
    static const char msg[] = "blocker: altering system time is restricted by Night Curfew anti-tamper policy\n";
    ssize_t written = write(STDERR_FILENO, msg, sizeof(msg) - 1);
    (void)written;
}

int clock_settime(clockid_t clk_id, const struct timespec *tp) {
    if (clk_id == CLOCK_REALTIME
#ifdef CLOCK_REALTIME_ALARM
        || clk_id == CLOCK_REALTIME_ALARM
#endif
#ifdef CLOCK_REALTIME_COARSE
        || clk_id == CLOCK_REALTIME_COARSE
#endif
    ) {
        if (!is_authorized()) {
            log_blocked("clock_settime");
            errno = EPERM;
            return -1;
        }
    }
    typedef int (*orig_func_t)(clockid_t, const struct timespec *);
    orig_func_t orig = (orig_func_t)dlsym(RTLD_NEXT, "clock_settime");
    return orig ? orig(clk_id, tp) : -1;
}

int settimeofday(const struct timeval *tv, const struct timezone *tz) {
    if (tv != NULL) {
        if (!is_authorized()) {
            log_blocked("settimeofday");
            errno = EPERM;
            return -1;
        }
    }
    typedef int (*orig_func_t)(const struct timeval *, const struct timezone *);
    orig_func_t orig = (orig_func_t)dlsym(RTLD_NEXT, "settimeofday");
    return orig ? orig(tv, tz) : -1;
}

int adjtimex(struct timex *buf) {
    if (buf->modes != 0) {
        if (!is_authorized()) {
            log_blocked("adjtimex");
            errno = EPERM;
            return -1;
        }
    }
    typedef int (*orig_func_t)(struct timex *);
    orig_func_t orig = (orig_func_t)dlsym(RTLD_NEXT, "adjtimex");
    return orig ? orig(buf) : -1;
}

int clock_adjtime(clockid_t clk_id, struct timex *buf) {
    if (clk_id == CLOCK_REALTIME && buf->modes != 0) {
        if (!is_authorized()) {
            log_blocked("clock_adjtime");
            errno = EPERM;
            return -1;
        }
    }
    typedef int (*orig_func_t)(clockid_t, struct timex *);
    orig_func_t orig = (orig_func_t)dlsym(RTLD_NEXT, "clock_adjtime");
    return orig ? orig(clk_id, buf) : -1;
}

int stime(const time_t *t) {
    if (!is_authorized()) {
        log_blocked("stime");
        errno = EPERM;
        return -1;
    }
    typedef int (*orig_func_t)(const time_t *);
    orig_func_t orig = (orig_func_t)dlsym(RTLD_NEXT, "stime");
    return orig ? orig(t) : -1;
}
