#ifndef NOISE_INJECTOR_H
#define NOISE_INJECTOR_H

#include <pthread.h>

/* Maximum number of CPU cores we support */
#define MAX_CORES 256

/* Start one noise-injection thread per CPU core.
 * Each thread is pinned to its core and generates random bursts of
 * arithmetic work interleaved with random sleeps to corrupt the
 * PSU acoustic channel.
 *
 * num_cores — number of online CPUs (from sysconf/nproc)
 *
 * Returns 0 on success.  Individual thread-start failures are logged
 * but not fatal. */
int  noise_injector_start(int num_cores);

/* Signal all noise threads to stop and join them. */
void noise_injector_stop(void);

/* Return the pthread_t for a given core's noise thread (for PID exclusion). */
pthread_t noise_injector_thread(int core);

#endif /* NOISE_INJECTOR_H */
