#define _GNU_SOURCE
#include "rapl_monitor.h"
#include "goertzel.h"
#include "logging.h"

#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

/* ── Constants ─────────────────────────────────────────────────────────── */

#define RAPL_SAMPLE_HZ     1000   /* 1 kHz RAPL sampling */
#define RAPL_BUFFER_SIZE   2000   /* 2-second circular buffer */
#define GOERTZEL_FREQ_LO   20.0   /* lowest scan frequency (Hz) */
#define GOERTZEL_FREQ_HI   480.0  /* highest scan frequency (Hz) */
#define GOERTZEL_BINS      25     /* number of frequency bins */
#define ANOMALY_RATIO      4.0    /* peak-to-mean threshold */

#define IPC_SAMPLE_MS      50     /* IPC sampling interval */
#define IPC_WINDOW          20    /* samples for IPC variance (1 second) */
#define IPC_VARIANCE_THRESH 0.01  /* low IPC variance = suspicious */

#define MAX_CORES          256

/* ── perf_event_open wrapper ───────────────────────────────────────────── */

static int perf_event_open(struct perf_event_attr *attr, pid_t pid,
                           int cpu, int group_fd, unsigned long flags)
{
    return (int)syscall(SYS_perf_event_open, attr, pid, cpu, group_fd, flags);
}

/* ── Module state ──────────────────────────────────────────────────────── */

static volatile int  g_running;
static pthread_t     g_thread;

static int           g_rapl_fd = -1;    /* RAPL energy-pkg perf fd */
static bool          g_has_rapl;

static int           g_cycles_fd[MAX_CORES];
static int           g_instr_fd[MAX_CORES];
static bool          g_has_ipc;
static int           g_num_cores;

/* Shared anomaly state, protected by atomic flag + mutex */
static pthread_mutex_t g_state_mutex = PTHREAD_MUTEX_INITIALIZER;
static anomaly_state_t g_state;

/* ── RAPL energy type discovery ────────────────────────────────────────── */

static int find_rapl_type(void)
{
    FILE *fp = fopen("/sys/bus/event_source/devices/power/type", "re");
    if (!fp)
        return -1;
    int type = -1;
    if (fscanf(fp, "%d", &type) != 1)
        type = -1;
    fclose(fp);
    return type;
}

static int find_rapl_energy_config(void)
{
    /* Try energy-pkg first, then energy-cores */
    const char *paths[] = {
        "/sys/bus/event_source/devices/power/events/energy-pkg",
        "/sys/bus/event_source/devices/power/events/energy-cores",
        NULL
    };

    for (int i = 0; paths[i]; i++) {
        FILE *fp = fopen(paths[i], "re");
        if (!fp)
            continue;
        /* Format: "event=0xNN" */
        int config = -1;
        if (fscanf(fp, "event=%i", &config) != 1)
            config = -1;
        fclose(fp);
        if (config >= 0)
            return config;
    }
    return -1;
}

/* ── Setup helpers ─────────────────────────────────────────────────────── */

static int setup_rapl(void)
{
    int type = find_rapl_type();
    int config = find_rapl_energy_config();

    if (type < 0 || config < 0) {
        log_msg(LOG_WARN, "RAPL perf events not available (type=%d config=%d)",
                type, config);
        return -1;
    }

    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.size = sizeof(attr);
    attr.type = (uint32_t)type;
    attr.config = (uint64_t)config;
    attr.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED |
                       PERF_FORMAT_TOTAL_TIME_RUNNING;

    /* System-wide, CPU 0 */
    g_rapl_fd = perf_event_open(&attr, -1, 0, -1, 0);
    if (g_rapl_fd < 0) {
        log_msg(LOG_WARN, "perf_event_open for RAPL failed: %s", strerror(errno));
        return -1;
    }

    ioctl(g_rapl_fd, PERF_EVENT_IOC_ENABLE, 0);
    log_msg(LOG_INFO, "Mode A: RAPL energy monitoring active (type=%d config=0x%x)",
            type, config);
    return 0;
}

static int setup_ipc(int num_cores)
{
    int ok_count = 0;

    for (int i = 0; i < num_cores && i < MAX_CORES; i++) {
        g_cycles_fd[i] = -1;
        g_instr_fd[i] = -1;

        struct perf_event_attr attr;

        /* CPU_CYCLES */
        memset(&attr, 0, sizeof(attr));
        attr.size = sizeof(attr);
        attr.type = PERF_TYPE_HARDWARE;
        attr.config = PERF_COUNT_HW_CPU_CYCLES;
        attr.read_format = 0;

        g_cycles_fd[i] = perf_event_open(&attr, -1, i, -1, 0);
        if (g_cycles_fd[i] < 0)
            continue;

        /* INSTRUCTIONS */
        memset(&attr, 0, sizeof(attr));
        attr.size = sizeof(attr);
        attr.type = PERF_TYPE_HARDWARE;
        attr.config = PERF_COUNT_HW_INSTRUCTIONS;
        attr.read_format = 0;

        g_instr_fd[i] = perf_event_open(&attr, -1, i, -1, 0);
        if (g_instr_fd[i] < 0) {
            close(g_cycles_fd[i]);
            g_cycles_fd[i] = -1;
            continue;
        }

        ioctl(g_cycles_fd[i], PERF_EVENT_IOC_ENABLE, 0);
        ioctl(g_instr_fd[i], PERF_EVENT_IOC_ENABLE, 0);
        ok_count++;
    }

    if (ok_count == 0) {
        log_msg(LOG_WARN, "IPC perf counters not available on any core");
        return -1;
    }

    log_msg(LOG_INFO, "Mode B: IPC monitoring active on %d/%d cores",
            ok_count, num_cores);
    return 0;
}

/* ── Read helpers ──────────────────────────────────────────────────────── */

static uint64_t read_rapl_energy(void)
{
    /* read format: { value, time_enabled, time_running } */
    struct {
        uint64_t value;
        uint64_t time_enabled;
        uint64_t time_running;
    } data;

    if (read(g_rapl_fd, &data, sizeof(data)) != (ssize_t)sizeof(data))
        return 0;
    return data.value;
}

static uint64_t read_counter(int fd)
{
    uint64_t val = 0;
    if (read(fd, &val, sizeof(val)) != (ssize_t)sizeof(val))
        return 0;
    return val;
}

/* ── Monitor thread ────────────────────────────────────────────────────── */

static void nanosleep_us(unsigned us)
{
    struct timespec ts = {
        .tv_sec  = us / 1000000,
        .tv_nsec = (long)(us % 1000000) * 1000L
    };
    nanosleep(&ts, NULL);
}

static void *monitor_thread(void *arg)
{
    (void)arg;

    /* RAPL circular buffer */
    double rapl_deltas[RAPL_BUFFER_SIZE];
    int    rapl_idx = 0;
    int    rapl_count = 0;
    uint64_t prev_energy = 0;

    /* IPC tracking per core */
    uint64_t prev_cycles[MAX_CORES];
    uint64_t prev_instr[MAX_CORES];
    double   ipc_history[MAX_CORES][IPC_WINDOW];
    int      ipc_idx = 0;
    int      ipc_count = 0;

    memset(prev_cycles, 0, sizeof(prev_cycles));
    memset(prev_instr, 0, sizeof(prev_instr));
    memset(ipc_history, 0, sizeof(ipc_history));

    if (g_has_rapl)
        prev_energy = read_rapl_energy();

    /* Read initial counter values */
    if (g_has_ipc) {
        for (int c = 0; c < g_num_cores; c++) {
            if (g_cycles_fd[c] >= 0) {
                prev_cycles[c] = read_counter(g_cycles_fd[c]);
                prev_instr[c]  = read_counter(g_instr_fd[c]);
            }
        }
    }

    unsigned rapl_tick = 0;
    const unsigned ipc_every = (IPC_SAMPLE_MS * 1000) / (1000000 / RAPL_SAMPLE_HZ);
    /* ipc_every = how many RAPL ticks between IPC samples */

    while (g_running) {
        nanosleep_us(1000000 / RAPL_SAMPLE_HZ); /* 1ms at 1kHz */
        rapl_tick++;

        /* ── Mode A: RAPL energy delta ─────────────────────────────── */
        if (g_has_rapl) {
            uint64_t energy = read_rapl_energy();
            double delta = (double)(energy - prev_energy);
            prev_energy = energy;

            rapl_deltas[rapl_idx] = delta;
            rapl_idx = (rapl_idx + 1) % RAPL_BUFFER_SIZE;
            if (rapl_count < RAPL_BUFFER_SIZE)
                rapl_count++;

            /* Run Goertzel scan every 2 seconds (2000 samples at 1kHz) */
            if (rapl_count >= RAPL_BUFFER_SIZE &&
                rapl_idx == 0) {
                double peak_freq = 0.0;
                double ratio = goertzel_scan(rapl_deltas, RAPL_BUFFER_SIZE,
                                             (double)RAPL_SAMPLE_HZ,
                                             GOERTZEL_FREQ_LO, GOERTZEL_FREQ_HI,
                                             GOERTZEL_BINS, &peak_freq);

                pthread_mutex_lock(&g_state_mutex);
                g_state.rapl_peak_ratio = ratio;
                g_state.rapl_peak_freq  = peak_freq;
                g_state.rapl_anomaly    = (ratio > ANOMALY_RATIO);
                pthread_mutex_unlock(&g_state_mutex);

                if (ratio > ANOMALY_RATIO) {
                    log_msg(LOG_WARN, "Mode A: spectral anomaly detected "
                            "(ratio=%.1f, peak=%.0f Hz)", ratio, peak_freq);
                }
            }
        }

        /* ── Mode B: IPC sampling ──────────────────────────────────── */
        if (g_has_ipc && (rapl_tick % ipc_every == 0)) {
            double ipc_vals[MAX_CORES];
            int    ipc_valid = 0;

            for (int c = 0; c < g_num_cores; c++) {
                if (g_cycles_fd[c] < 0)
                    continue;

                uint64_t cycles = read_counter(g_cycles_fd[c]);
                uint64_t instr  = read_counter(g_instr_fd[c]);

                uint64_t dc = cycles - prev_cycles[c];
                uint64_t di = instr  - prev_instr[c];

                prev_cycles[c] = cycles;
                prev_instr[c]  = instr;

                double ipc = (dc > 0) ? (double)di / (double)dc : 0.0;
                ipc_vals[c] = ipc;
                ipc_history[c][ipc_idx % IPC_WINDOW] = ipc;
                ipc_valid++;
            }

            ipc_idx++;
            if (ipc_count < IPC_WINDOW)
                ipc_count++;

            /* Compute variance of per-core IPC values if we have a full window */
            if (ipc_count >= IPC_WINDOW && ipc_valid > 1) {
                /* Cross-core IPC variance (current sample) */
                double sum = 0.0, sum2 = 0.0;
                for (int c = 0; c < g_num_cores; c++) {
                    if (g_cycles_fd[c] < 0)
                        continue;
                    sum  += ipc_vals[c];
                    sum2 += ipc_vals[c] * ipc_vals[c];
                }
                double mean = sum / (double)ipc_valid;
                double var  = sum2 / (double)ipc_valid - mean * mean;
                if (var < 0.0) var = 0.0;

                /* Also check temporal variance per core (should be low during attack) */
                double max_temporal_var = 0.0;
                for (int c = 0; c < g_num_cores; c++) {
                    if (g_cycles_fd[c] < 0)
                        continue;
                    double ts = 0.0, ts2 = 0.0;
                    for (int j = 0; j < IPC_WINDOW; j++) {
                        double v = ipc_history[c][j];
                        ts  += v;
                        ts2 += v * v;
                    }
                    double tmean = ts / IPC_WINDOW;
                    double tvar  = ts2 / IPC_WINDOW - tmean * tmean;
                    if (tvar > max_temporal_var)
                        max_temporal_var = tvar;
                }

                /* Attack signature: low cross-core variance AND low temporal variance */
                bool anomaly = (var < IPC_VARIANCE_THRESH) &&
                               (max_temporal_var < IPC_VARIANCE_THRESH) &&
                               (mean > 0.5); /* IPC must be meaningful */

                pthread_mutex_lock(&g_state_mutex);
                g_state.ipc_variance = var;
                g_state.ipc_anomaly  = anomaly;
                pthread_mutex_unlock(&g_state_mutex);

                if (anomaly) {
                    log_msg(LOG_WARN, "Mode B: IPC uniformity anomaly "
                            "(cross-core var=%.6f, max temporal var=%.6f, "
                            "mean IPC=%.2f)", var, max_temporal_var, mean);
                }
            }
        }
    }

    return NULL;
}

/* ── Public API ────────────────────────────────────────────────────────── */

int rapl_monitor_start(int num_cores)
{
    g_num_cores = (num_cores > MAX_CORES) ? MAX_CORES : num_cores;

    /* Initialize all fds to -1 */
    for (int i = 0; i < MAX_CORES; i++) {
        g_cycles_fd[i] = -1;
        g_instr_fd[i]  = -1;
    }

    g_has_rapl = (setup_rapl() == 0);
    g_has_ipc  = (setup_ipc(g_num_cores) == 0);

    if (!g_has_rapl && !g_has_ipc) {
        log_msg(LOG_WARN, "Neither RAPL nor IPC perf counters available. "
                "Modes A and B disabled — falling back to Mode C only.");
        return -1;
    }

    memset(&g_state, 0, sizeof(g_state));
    g_running = 1;

    int ret = pthread_create(&g_thread, NULL, monitor_thread, NULL);
    if (ret != 0) {
        log_msg(LOG_ERROR, "Failed to start RAPL monitor thread: %s",
                strerror(ret));
        return -1;
    }

    return 0;
}

void rapl_monitor_stop(void)
{
    g_running = 0;
    pthread_join(g_thread, NULL);

    if (g_rapl_fd >= 0) {
        close(g_rapl_fd);
        g_rapl_fd = -1;
    }
    for (int i = 0; i < g_num_cores; i++) {
        if (g_cycles_fd[i] >= 0) { close(g_cycles_fd[i]); g_cycles_fd[i] = -1; }
        if (g_instr_fd[i] >= 0)  { close(g_instr_fd[i]);  g_instr_fd[i] = -1;  }
    }

    log_msg(LOG_INFO, "RAPL monitor stopped");
}

anomaly_state_t rapl_monitor_get_state(void)
{
    anomaly_state_t s;
    pthread_mutex_lock(&g_state_mutex);
    s = g_state;
    pthread_mutex_unlock(&g_state_mutex);
    return s;
}

bool rapl_monitor_has_rapl(void)
{
    return g_has_rapl;
}

bool rapl_monitor_has_ipc(void)
{
    return g_has_ipc;
}
