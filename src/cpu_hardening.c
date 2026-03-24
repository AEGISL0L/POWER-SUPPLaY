#include "cpu_hardening.h"
#include "logging.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PSTATE_DIR "/sys/devices/system/cpu/intel_pstate"
#define CPU_DIR    "/sys/devices/system/cpu"

/* Read an integer from a sysfs file.  Returns the value or -1 on error. */
static int sysfs_read_int(const char *path)
{
    FILE *fp = fopen(path, "re");
    if (!fp)
        return -1;
    int val = -1;
    if (fscanf(fp, "%d", &val) != 1)
        val = -1;
    fclose(fp);
    return val;
}

/* Write an integer to a sysfs file.  Returns 0 on success, -1 on error. */
static int sysfs_write_int(const char *path, int val)
{
    FILE *fp = fopen(path, "we");
    if (!fp)
        return -1;
    int ret = (fprintf(fp, "%d", val) > 0) ? 0 : -1;
    fclose(fp);
    return ret;
}

/* Write a string to a sysfs file. */
static int sysfs_write_str(const char *path, const char *str)
{
    FILE *fp = fopen(path, "we");
    if (!fp)
        return -1;
    int ret = (fprintf(fp, "%s", str) > 0) ? 0 : -1;
    fclose(fp);
    return ret;
}

static int harden_pstate(void)
{
    char path[256];

    snprintf(path, sizeof(path), "%s/min_perf_pct", PSTATE_DIR);
    if (access(path, F_OK) != 0)
        return -1;

    int orig_min  = sysfs_read_int(path);

    snprintf(path, sizeof(path), "%s/max_perf_pct", PSTATE_DIR);
    int orig_max  = sysfs_read_int(path);

    snprintf(path, sizeof(path), "%s/no_turbo", PSTATE_DIR);
    int orig_turbo = sysfs_read_int(path);

    /* Raise min first (must be <= current max), then lower max */
    snprintf(path, sizeof(path), "%s/min_perf_pct", PSTATE_DIR);
    sysfs_write_int(path, 85);

    snprintf(path, sizeof(path), "%s/max_perf_pct", PSTATE_DIR);
    sysfs_write_int(path, 90);

    snprintf(path, sizeof(path), "%s/no_turbo", PSTATE_DIR);
    sysfs_write_int(path, 1);

    log_msg(LOG_INFO, "intel_pstate hardened: min_perf_pct %d->85, "
            "max_perf_pct %d->90, no_turbo %d->1",
            orig_min, orig_max, orig_turbo);
    return 0;
}

static int harden_cpufreq(void)
{
    DIR *dir = opendir(CPU_DIR);
    if (!dir)
        return -1;

    int applied = 0;
    struct dirent *ent;
    char path[512];

    while ((ent = readdir(dir)) != NULL) {
        /* Match cpu0, cpu1, ... */
        if (strncmp(ent->d_name, "cpu", 3) != 0)
            continue;
        if (ent->d_name[3] < '0' || ent->d_name[3] > '9')
            continue;

        /* Set governor to powersave */
        snprintf(path, sizeof(path), "%s/%s/cpufreq/scaling_governor",
                 CPU_DIR, ent->d_name);
        sysfs_write_str(path, "powersave");

        /* Pin max_freq = min_freq */
        snprintf(path, sizeof(path), "%s/%s/cpufreq/scaling_min_freq",
                 CPU_DIR, ent->d_name);
        int min_freq = sysfs_read_int(path);
        if (min_freq > 0) {
            snprintf(path, sizeof(path), "%s/%s/cpufreq/scaling_max_freq",
                     CPU_DIR, ent->d_name);
            sysfs_write_int(path, min_freq);
        }

        applied = 1;
    }
    closedir(dir);

    if (applied)
        log_msg(LOG_INFO, "cpufreq: governor=powersave, frequency pinned "
                "to minimum on all cores");

    return applied ? 0 : -1;
}

void harden_cpu_frequency(void)
{
    int any = 0;

    if (harden_pstate() == 0)
        any = 1;
    if (harden_cpufreq() == 0)
        any = 1;

    if (!any)
        log_msg(LOG_WARN, "no CPU frequency control found "
                "(intel_pstate/cpufreq). Frequency pinning skipped.");
}
