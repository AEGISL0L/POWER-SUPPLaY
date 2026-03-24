#define _GNU_SOURCE
#include "noise_injector.h"
#include "logging.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile int g_running;
static pthread_t    g_threads[MAX_CORES];
static int          g_num_cores;

/* Read random bytes from /dev/urandom.  Falls back to clock-based seed
 * if /dev/urandom is unavailable. */
static uint32_t rand_u32(void)
{
    uint32_t v;
    /* Use /dev/urandom for CSPRNG-quality randomness */
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, &v, sizeof(v));
        close(fd);
        if (n == (ssize_t)sizeof(v))
            return v;
    }
    /* Fallback: clock-based (poor quality, but non-fatal) */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    v = (uint32_t)(ts.tv_nsec ^ ts.tv_sec ^ (uintptr_t)&v);
    return v;
}

static void nanosleep_ms(unsigned ms)
{
    struct timespec ts = {
        .tv_sec  = ms / 1000,
        .tv_nsec = (long)(ms % 1000) * 1000000L
    };
    nanosleep(&ts, NULL);
}

static void *noise_thread(void *arg)
{
    int core_id = (int)(intptr_t)arg;

    /* Pin to core */
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(core_id, &cpuset);
    pthread_setaffinity_np(pthread_self(), sizeof(cpuset), &cpuset);

    log_msg(LOG_INFO, "  core %d: noise injector tid=%ld",
            core_id, (long)gettid());

    while (g_running) {
        /* Random busy spin: 1-20 ms worth of arithmetic work.
         * ~50000 iterations ~ 1-20 ms depending on CPU speed.
         * The exact duration doesn't matter; randomness does. */
        uint32_t rnd = rand_u32();
        unsigned work_iters = (rnd % 40000) + 5000;

        volatile unsigned dummy = 0;
        for (unsigned i = 0; i < work_iters; i++)
            dummy += i * 7 + 3;
        (void)dummy;

        /* Random sleep gap: 5-50 ms */
        rnd = rand_u32();
        unsigned gap_ms = (rnd % 46) + 5;
        nanosleep_ms(gap_ms);
    }

    return NULL;
}

int noise_injector_start(int num_cores)
{
    if (num_cores > MAX_CORES)
        num_cores = MAX_CORES;

    g_num_cores = num_cores;
    g_running = 1;

    log_msg(LOG_INFO, "Starting per-core CPU noise injectors (%d cores)",
            num_cores);

    for (int i = 0; i < num_cores; i++) {
        int ret = pthread_create(&g_threads[i], NULL, noise_thread,
                                 (void *)(intptr_t)i);
        if (ret != 0)
            log_msg(LOG_WARN, "  core %d: failed to start noise thread: %s",
                    i, strerror(ret));
    }

    return 0;
}

void noise_injector_stop(void)
{
    g_running = 0;
    for (int i = 0; i < g_num_cores; i++) {
        if (g_threads[i])
            pthread_join(g_threads[i], NULL);
    }
    log_msg(LOG_INFO, "All noise injector threads stopped");
}

pthread_t noise_injector_thread(int core)
{
    if (core >= 0 && core < g_num_cores)
        return g_threads[core];
    return 0;
}
