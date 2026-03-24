#define _GNU_SOURCE
#include "process_detector.h"
#include "logging.h"
#include "noise_injector.h"
#include "rapl_monitor.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ── Constants ─────────────────────────────────────────────────────────── */

#define SAMPLE_INTERVAL_MS  50
#define WINDOW_SAMPLES      40    /* 40 x 50ms = 2s */
#define CONFIRM_WINDOWS     3

/* Normal thresholds (Mode C standalone) */
#define CPU_LO              35
#define CPU_HI              65
#define VARIANCE_MAX        100
#define MIN_THREADS_FACTOR  1     /* threads >= num_cores * factor */

/* Relaxed thresholds (when Mode A or B detects anomaly) */
#define CPU_LO_RELAXED      20
#define CPU_HI_RELAXED      80
#define VARIANCE_MAX_RELAXED 200
#define MIN_THREADS_RELAXED  2

#define OSCILLATION_THRESHOLD 8

#define MAX_TRACKED_PIDS    4096

/* ── Per-process tracking ──────────────────────────────────────────────── */

typedef struct {
    pid_t    pid;
    uint64_t prev_ticks;
    uint64_t prev_time_ns;
    int      samples[WINDOW_SAMPLES];
    int      sample_idx;
    int      sample_count;
    int      confirm_count;
    int      active;  /* slot in use */
} proc_track_t;

static proc_track_t g_procs[MAX_TRACKED_PIDS];
static volatile int g_running;

/* ── Helpers ───────────────────────────────────────────────────────────── */

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void nanosleep_ms(unsigned ms)
{
    struct timespec ts = {
        .tv_sec  = ms / 1000,
        .tv_nsec = (long)(ms % 1000) * 1000000L
    };
    nanosleep(&ts, NULL);
}

static proc_track_t *find_or_alloc(pid_t pid)
{
    proc_track_t *free_slot = NULL;
    for (int i = 0; i < MAX_TRACKED_PIDS; i++) {
        if (g_procs[i].active && g_procs[i].pid == pid)
            return &g_procs[i];
        if (!g_procs[i].active && !free_slot)
            free_slot = &g_procs[i];
    }
    if (free_slot) {
        memset(free_slot, 0, sizeof(*free_slot));
        free_slot->pid = pid;
        free_slot->active = 1;
    }
    return free_slot;
}

/* Check if pid belongs to our own process tree */
static int is_excluded(pid_t pid, pid_t own_pid, int num_cores)
{
    if (pid == own_pid)
        return 1;

    /* Check if it's one of our noise threads (by TID) */
    for (int c = 0; c < num_cores; c++) {
        pthread_t t = noise_injector_thread(c);
        if (t && (pid_t)t == pid)
            return 1;
    }

    /* Check if parent is our PID */
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *fp = fopen(path, "re");
    if (!fp)
        return 0;

    /* Skip pid (comm) state ppid — ppid is field 4 */
    int ppid = 0;
    char buf[512];
    if (fgets(buf, sizeof(buf), fp)) {
        /* Find the closing ')' of comm field, then parse state and ppid */
        char *p = strrchr(buf, ')');
        if (p) {
            int scanned = sscanf(p + 2, "%*c %d", &ppid);
            (void)scanned;
        }
    }
    fclose(fp);

    return (ppid == own_pid);
}

/* Skip n whitespace-delimited tokens in a string; return pointer past them */
static const char *skip_tokens(const char *s, int n)
{
    for (int i = 0; i < n; i++) {
        while (*s && *s == ' ') s++;
        while (*s && *s != ' ') s++;
    }
    while (*s && *s == ' ') s++;
    return s;
}

/* Read utime+stime from /proc/pid/stat */
static int read_cpu_ticks(pid_t pid, uint64_t *ticks)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *fp = fopen(path, "re");
    if (!fp)
        return -1;

    char buf[512];
    if (!fgets(buf, sizeof(buf), fp)) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    /* Find closing ')' of comm, then skip to field 14 (utime) and 15 (stime).
     * After ')': state(3) ppid(4) pgrp(5) session(6) tty_nr(7) tpgid(8)
     * flags(9) minflt(10) cminflt(11) majflt(12) cmajflt(13) utime(14) stime(15)
     * = 11 fields to skip before utime */
    char *p = strrchr(buf, ')');
    if (!p)
        return -1;

    const char *pos = skip_tokens(p + 2, 11); /* skip fields 3-13 */
    unsigned long utime = 0, stime = 0;
    if (sscanf(pos, "%lu %lu", &utime, &stime) != 2)
        return -1;

    *ticks = utime + stime;
    return 0;
}

/* Count threads via /proc/pid/stat field 20 (num_threads).
 * After ')': fields 3..19 = 17 fields to skip, then field 20. */
static int count_threads(pid_t pid)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *fp = fopen(path, "re");
    if (!fp)
        return 1;

    char buf[1024];
    if (!fgets(buf, sizeof(buf), fp)) {
        fclose(fp);
        return 1;
    }
    fclose(fp);

    char *p = strrchr(buf, ')');
    if (!p)
        return 1;

    const char *pos = skip_tokens(p + 2, 17); /* skip fields 3-19 */
    long nthreads = 1;
    if (sscanf(pos, "%ld", &nthreads) != 1)
        return 1;

    return (int)nthreads;
}

/* Read process comm name */
static void read_comm(pid_t pid, char *buf, size_t len)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    FILE *fp = fopen(path, "re");
    if (!fp) {
        snprintf(buf, len, "unknown");
        return;
    }
    if (!fgets(buf, (int)len, fp))
        snprintf(buf, len, "unknown");
    fclose(fp);
    /* Strip trailing newline */
    size_t l = strlen(buf);
    if (l > 0 && buf[l - 1] == '\n')
        buf[l - 1] = '\0';
}

/* ── Main detector loop ───────────────────────────────────────────────── */

void process_detector_run(int num_cores, pid_t own_pid)
{
    g_running = 1;
    int iteration = 0;

    log_msg(LOG_INFO, "Detector active (interval=%dms, window=%d, "
            "osc_threshold=%d, sustained=%d-%d%%/var<=%d, confirm=%d)",
            SAMPLE_INTERVAL_MS, WINDOW_SAMPLES, OSCILLATION_THRESHOLD,
            CPU_LO, CPU_HI, VARIANCE_MAX, CONFIRM_WINDOWS);

    while (g_running) {
        nanosleep_ms(SAMPLE_INTERVAL_MS);
        uint64_t now = now_ns();

        /* Check system-level anomaly state from Mode A/B */
        anomaly_state_t anomaly = rapl_monitor_get_state();
        int relaxed = anomaly.rapl_anomaly || anomaly.ipc_anomaly;

        int cpu_lo   = relaxed ? CPU_LO_RELAXED  : CPU_LO;
        int cpu_hi   = relaxed ? CPU_HI_RELAXED  : CPU_HI;
        int var_max  = relaxed ? VARIANCE_MAX_RELAXED : VARIANCE_MAX;
        int min_thr  = relaxed ? MIN_THREADS_RELAXED :
                                 (num_cores * MIN_THREADS_FACTOR);

        /* Scan /proc for process PIDs */
        DIR *dir = opendir("/proc");
        if (!dir)
            continue;

        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            if (ent->d_name[0] < '0' || ent->d_name[0] > '9')
                continue;

            pid_t pid = (pid_t)atoi(ent->d_name);
            if (pid <= 0)
                continue;
            if (is_excluded(pid, own_pid, num_cores))
                continue;

            uint64_t ticks;
            if (read_cpu_ticks(pid, &ticks) != 0)
                continue;

            proc_track_t *pt = find_or_alloc(pid);
            if (!pt)
                continue;

            if (pt->prev_time_ns > 0) {
                uint64_t dt_ticks = ticks - pt->prev_ticks;
                uint64_t dt_ns   = now - pt->prev_time_ns;

                int cpu_pct = 0;
                if (dt_ticks > 0 && dt_ns > 0) {
                    long hz = sysconf(_SC_CLK_TCK);
                    if (hz <= 0) hz = 100;
                    cpu_pct = (int)(dt_ticks * 1000000000ULL * 100 /
                                    ((uint64_t)hz * dt_ns * (uint64_t)num_cores + 1));
                }

                int idx = pt->sample_idx;
                pt->samples[idx] = cpu_pct;
                pt->sample_idx = (idx + 1) % WINDOW_SAMPLES;
                if (pt->sample_count < WINDOW_SAMPLES)
                    pt->sample_count++;

                /* Analyze once we have a full window */
                if (iteration > WINDOW_SAMPLES && pt->sample_count >= WINDOW_SAMPLES) {
                    /* Mode C-A: threshold crossing count */
                    int crossings = 0, prev_above = -1;
                    long sum = 0, sum_sq = 0;

                    for (int i = 0; i < WINDOW_SAMPLES; i++) {
                        int s = pt->samples[i];
                        sum += s;
                        sum_sq += (long)s * s;
                        int above = (s > 50) ? 1 : 0;
                        if (prev_above >= 0 && above != prev_above)
                            crossings++;
                        prev_above = above;
                    }

                    /* Mode C-B: sustained midrange + low variance */
                    int mean = (int)(sum / WINDOW_SAMPLES);
                    int variance = (int)(sum_sq / WINDOW_SAMPLES - (long)mean * mean);
                    int sustained_hit = 0;
                    int nthreads = 0;

                    if (mean >= cpu_lo && mean <= cpu_hi && variance <= var_max) {
                        nthreads = count_threads(pid);
                        if (nthreads >= min_thr)
                            sustained_hit = 1;
                    }

                    /* Combine */
                    int detected = 0;
                    char reason[256] = {0};

                    if (crossings >= OSCILLATION_THRESHOLD) {
                        detected = 1;
                        snprintf(reason, sizeof(reason),
                                 "oscillation(crossings=%d)", crossings);
                    }

                    if (sustained_hit) {
                        detected = 1;
                        size_t len = strlen(reason);
                        snprintf(reason + len, sizeof(reason) - len,
                                 "%ssustained_midrange(mean=%d%%,var=%d,threads=%d)",
                                 len > 0 ? " + " : "",
                                 mean, variance, nthreads);
                    }

                    if (detected) {
                        pt->confirm_count++;

                        char comm[64];
                        read_comm(pid, comm, sizeof(comm));

                        log_msg(LOG_WARN, "DETECT: pid=%d comm=%s reason=%s "
                                "confirm=%d/%d%s",
                                pid, comm, reason,
                                pt->confirm_count, CONFIRM_WINDOWS,
                                relaxed ? " [relaxed]" : "");

                        if (pt->confirm_count >= CONFIRM_WINDOWS) {
                            if (kill(pid, SIGKILL) == 0) {
                                log_msg(LOG_INFO, "KILLED: pid=%d comm=%s — "
                                        "%s — confirmed", pid, comm, reason);
                                log_alert("KILLED pid=%d (%s) reason=%s",
                                          pid, comm, reason);
                            } else {
                                log_msg(LOG_WARN, "KILL FAILED: pid=%d "
                                        "may already be gone", pid);
                            }
                            pt->confirm_count = 0;
                            pt->active = 0;
                        }
                    } else {
                        pt->confirm_count = 0;
                    }
                }
            }

            pt->prev_ticks   = ticks;
            pt->prev_time_ns = now;
        }
        closedir(dir);

        /* Mark stale entries (process gone) */
        for (int i = 0; i < MAX_TRACKED_PIDS; i++) {
            if (!g_procs[i].active)
                continue;
            char path[64];
            snprintf(path, sizeof(path), "/proc/%d", g_procs[i].pid);
            if (access(path, F_OK) != 0)
                g_procs[i].active = 0;
        }

        iteration++;
    }
}

void process_detector_stop(void)
{
    g_running = 0;
}
