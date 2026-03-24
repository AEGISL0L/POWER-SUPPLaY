#ifndef CPU_HARDENING_H
#define CPU_HARDENING_H

/* Pin CPU frequency to a narrow band to minimize the dynamic power range
 * available for PSU modulation.
 *
 * Strategy A: intel_pstate — pin min/max to 85-90%, disable Turbo
 * Strategy B: cpufreq governor — set powersave + pin to minimum freq
 *
 * Logs results.  Never fatal: if neither driver is available, logs a
 * warning and returns. */
void harden_cpu_frequency(void);

#endif /* CPU_HARDENING_H */
