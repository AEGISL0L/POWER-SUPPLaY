#define _GNU_SOURCE
#include "cpu_hardening.h"
#include "logging.h"
#include "noise_injector.h"
#include "process_detector.h"
#include "rapl_monitor.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAIN_LOG     "/var/log/powersupplay-mitigation.log"
#define SECURITY_LOG "/var/log/security-monitor.log"

static volatile sig_atomic_t g_shutdown;
static int g_has_rapl_monitor;

static void signal_handler(int sig)
{
    (void)sig;
    g_shutdown = 1;
    process_detector_stop();
}

int main(void)
{
    /* Determine CPU count */
    int num_cores = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (num_cores < 1)
        num_cores = 1;

    /* Initialize logging */
    if (logging_init(MAIN_LOG, SECURITY_LOG) != 0) {
        fprintf(stderr, "Failed to initialize logging, continuing with stderr only\n");
        /* Non-fatal: log_msg will still write to stderr */
    }

    log_msg(LOG_INFO, "POWER-SUPPLaY mitigation daemon starting "
            "(pid=%d, cores=%d)", getpid(), num_cores);

    /* Install signal handlers for clean shutdown */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);

    /* Mitigation 1: Harden CPU frequency */
    harden_cpu_frequency();

    /* Mitigation 2: Start per-core noise injection */
    noise_injector_start(num_cores);

    /* Start RAPL + IPC monitoring (Modes A + B) */
    g_has_rapl_monitor = (rapl_monitor_start(num_cores) == 0);

    if (!g_has_rapl_monitor)
        log_msg(LOG_WARN, "Running in Mode C only (process heuristics). "
                "For Modes A+B, ensure perf_event access is permitted "
                "(CAP_PERFMON or perf_event_paranoid <= 1).");

    /* Mitigation 3: Process detector (runs in main thread, blocks) */
    process_detector_run(num_cores, getpid());

    /* Shutdown sequence */
    log_msg(LOG_INFO, "Shutting down...");

    if (g_has_rapl_monitor)
        rapl_monitor_stop();

    noise_injector_stop();
    logging_shutdown();

    return 0;
}
