#ifndef RAPL_MONITOR_H
#define RAPL_MONITOR_H

#include <stdbool.h>

/* Anomaly state visible to other modules */
typedef struct {
    bool     rapl_anomaly;      /* Mode A: spectral anomaly in RAPL energy */
    double   rapl_peak_ratio;   /* peak-to-mean ratio from Goertzel scan */
    double   rapl_peak_freq;    /* frequency of the peak bin (Hz) */
    bool     ipc_anomaly;       /* Mode B: IPC uniformity anomaly */
    double   ipc_variance;      /* variance of per-core IPC values */
} anomaly_state_t;

/* Start the RAPL + HW perf counter monitoring thread.
 *
 * num_cores — number of online CPUs
 *
 * Returns 0 on success, -1 if no perf counters are available at all
 * (Mode A and B both failed — caller should fall back to Mode C only). */
int  rapl_monitor_start(int num_cores);

/* Stop the monitoring thread and close perf fds. */
void rapl_monitor_stop(void);

/* Get a snapshot of the current anomaly state (thread-safe read). */
anomaly_state_t rapl_monitor_get_state(void);

/* Returns true if Mode A (RAPL energy monitoring) is active. */
bool rapl_monitor_has_rapl(void);

/* Returns true if Mode B (IPC monitoring) is active. */
bool rapl_monitor_has_ipc(void);

#endif /* RAPL_MONITOR_H */
