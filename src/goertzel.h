#ifndef GOERTZEL_H
#define GOERTZEL_H

#include <stddef.h>

/* Compute the magnitude-squared of a single DFT bin at the given
 * target frequency using the Goertzel algorithm.
 *
 * samples   — array of real-valued samples (energy deltas)
 * n         — number of samples
 * target_hz — frequency bin to evaluate
 * sample_hz — sampling rate
 *
 * Returns |X(f)|^2 (magnitude squared). */
double goertzel_mag2(const double *samples, size_t n,
                     double target_hz, double sample_hz);

/* Scan multiple frequency bins and return the peak-to-mean ratio.
 *
 * samples    — array of real-valued samples
 * n          — number of samples
 * sample_hz  — sampling rate
 * freq_lo    — lowest frequency to scan (Hz)
 * freq_hi    — highest frequency to scan (Hz)
 * num_bins   — number of bins to evaluate between freq_lo and freq_hi
 * out_peak_freq — if non-NULL, receives the frequency of the peak bin
 *
 * Returns peak_mag / mean_mag.  A high ratio indicates periodic content. */
double goertzel_scan(const double *samples, size_t n, double sample_hz,
                     double freq_lo, double freq_hi, int num_bins,
                     double *out_peak_freq);

#endif /* GOERTZEL_H */
