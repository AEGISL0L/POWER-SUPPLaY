#include "goertzel.h"

#include <math.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

double goertzel_mag2(const double *samples, size_t n,
                     double target_hz, double sample_hz)
{
    if (n == 0 || sample_hz <= 0.0)
        return 0.0;

    double k = (double)n * target_hz / sample_hz;
    double w = 2.0 * M_PI * k / (double)n;
    double coeff = 2.0 * cos(w);

    double s0 = 0.0, s1 = 0.0, s2 = 0.0;

    for (size_t i = 0; i < n; i++) {
        s0 = samples[i] + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }

    /* |X(k)|^2 = s1^2 + s2^2 - coeff*s1*s2 */
    return s1 * s1 + s2 * s2 - coeff * s1 * s2;
}

double goertzel_scan(const double *samples, size_t n, double sample_hz,
                     double freq_lo, double freq_hi, int num_bins,
                     double *out_peak_freq)
{
    if (num_bins < 2 || n == 0)
        return 0.0;

    double step = (freq_hi - freq_lo) / (double)(num_bins - 1);
    double peak_mag = 0.0;
    double peak_freq = freq_lo;
    double sum_mag = 0.0;

    for (int i = 0; i < num_bins; i++) {
        double freq = freq_lo + step * (double)i;
        double mag = goertzel_mag2(samples, n, freq, sample_hz);
        sum_mag += mag;
        if (mag > peak_mag) {
            peak_mag = mag;
            peak_freq = freq;
        }
    }

    double mean_mag = sum_mag / (double)num_bins;

    if (out_peak_freq)
        *out_peak_freq = peak_freq;

    if (mean_mag <= 0.0)
        return 0.0;

    return peak_mag / mean_mag;
}
