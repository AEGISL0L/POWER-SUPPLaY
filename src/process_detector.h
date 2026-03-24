#ifndef PROCESS_DETECTOR_H
#define PROCESS_DETECTOR_H

#include <sys/types.h>

/* Start the process detector loop.  This runs in the calling thread
 * (main thread) and blocks until stop is requested via signal.
 *
 * num_cores  — number of online CPUs
 * own_pid    — PID of this daemon (to exclude from detection)
 *
 * The detector scans /proc every 50ms, applies Mode C heuristics,
 * and uses Mode A/B anomaly state from rapl_monitor to relax thresholds. */
void process_detector_run(int num_cores, pid_t own_pid);

/* Signal the detector to stop (called from signal handler). */
void process_detector_stop(void);

#endif /* PROCESS_DETECTOR_H */
