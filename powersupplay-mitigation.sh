#!/bin/bash
# POWER-SUPPLaY Mitigation (v2)
# Ref: Guri, Ben-Gurion University (2020)
#
# Attack: malware oscillates CPU load → modulates PSU switching frequency
#         → capacitors emit acoustic signal (0-24 kHz) → nearby receiver decodes data
#
# Mitigations (in order of effectiveness):
#   1. CPU frequency pinning — narrows CPU frequency range + disables Turbo,
#      with cpufreq governor fallback for AMD and non-pstate systems
#   2. CPU noise injection   — per-core random bursts to degrade channel SNR
#   3. Dual-mode detection   — oscillation crossing + sustained-midrange heuristic,
#      with thread-count awareness and proper PID exclusion

LOG="/var/log/powersupplay-mitigation.log"
PSTATE="/sys/devices/system/cpu/intel_pstate"
SAMPLE_INTERVAL=0.05  # 50 ms (faster sampling for better resolution)
WINDOW_SAMPLES=40     # 40 x 50 ms = 2-second window
OSCILLATION_THRESHOLD=8
# Sustained ~50% CPU detection parameters:
# When the attack modulates at kHz, it appears as steady ~50% CPU at our
# sampling resolution. Normal processes fluctuate more.
SUSTAINED_CPU_LO=35
SUSTAINED_CPU_HI=65
SUSTAINED_VARIANCE_MAX=100  # max variance (pct^2); stdev <= ~10%
# Consecutive windows with pattern before killing (reduces false positives)
CONFIRM_WINDOWS=3
CPU_COUNT=$(nproc)

# PIDs to exclude from detection (populated with our own process tree)
declare -a EXCLUDED_PIDS=()

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG"
}

# ── Mitigation 1: CPU frequency pinning ──────────────────────────────────────
# Pins CPU to a narrow frequency band to minimize the dynamic power range
# available for PSU modulation. The attack relies on large current swings
# between idle and full load; narrowing the band degrades signal amplitude.
#
# Strategy A: intel_pstate — pin min/max to a narrow band, disable Turbo
# Strategy B: cpufreq governor — set powersave + pin frequency (AMD, acpi-cpufreq)

harden_cpu_frequency() {
    local applied=0

    # Strategy A: intel_pstate
    if [[ -d "$PSTATE" ]]; then
        local orig_min orig_max orig_turbo
        orig_min=$(cat "$PSTATE/min_perf_pct" 2>/dev/null)
        orig_max=$(cat "$PSTATE/max_perf_pct" 2>/dev/null)
        orig_turbo=$(cat "$PSTATE/no_turbo" 2>/dev/null)

        # Pin to a narrow 5% band: 85-90%. The original used min=40 which
        # left 60% dynamic range — far too wide. A 5% band leaves minimal
        # room for modulation while keeping the system usable.
        # Order matters: raise min first (min < current max), then lower max.
        echo 85 > "$PSTATE/min_perf_pct" 2>/dev/null
        echo 90 > "$PSTATE/max_perf_pct" 2>/dev/null
        echo 1  > "$PSTATE/no_turbo" 2>/dev/null

        log "intel_pstate hardened: min_perf_pct $orig_min->85, max_perf_pct $orig_max->90, no_turbo $orig_turbo->1"
        applied=1
    fi

    # Strategy B: cpufreq governor (fallback for AMD, acpi-cpufreq, etc.)
    local cpufreq_applied=0
    for cpu_dir in /sys/devices/system/cpu/cpu[0-9]*/cpufreq; do
        [[ -d "$cpu_dir" ]] || continue

        # Set governor to powersave (constant low frequency)
        if [[ -f "$cpu_dir/scaling_governor" ]]; then
            echo "powersave" > "$cpu_dir/scaling_governor" 2>/dev/null
        fi

        # Pin min=max to lock frequency completely
        if [[ -f "$cpu_dir/scaling_min_freq" && -f "$cpu_dir/scaling_max_freq" ]]; then
            local min_freq
            min_freq=$(cat "$cpu_dir/scaling_min_freq" 2>/dev/null)
            if [[ -n "$min_freq" ]]; then
                echo "$min_freq" > "$cpu_dir/scaling_max_freq" 2>/dev/null
            fi
        fi

        cpufreq_applied=1
    done

    if (( cpufreq_applied )); then
        log "cpufreq: governor=powersave, frequency pinned to minimum on all cores"
        applied=1
    fi

    if (( applied == 0 )); then
        log "WARNING: no CPU frequency control found (intel_pstate/cpufreq). Frequency pinning skipped."
    fi
}

# ── Mitigation 2: CPU noise injection (per-core) ────────────────────────────
# Injects random CPU bursts on EVERY core to corrupt the PSU acoustic signal.
# The attacker uses all cores with barrier synchronization; a single-thread
# injector (as in v1) barely affects a multi-core attack. Per-core injection
# ensures interference across the full signal.
#
# Burst timing is randomized to spread spectral energy across the attack's
# frequency bands rather than concentrating at one frequency.

cpu_noise_injector_core() {
    local core_id=$1

    # Pin to specific core if taskset is available
    if command -v taskset &>/dev/null; then
        taskset -p -c "$core_id" "$BASHPID" &>/dev/null 2>&1
    fi

    while true; do
        # Random busy spin: 1-20 ms via arithmetic loop.
        # Using a loop counter avoids forking date(1) on every iteration.
        # ~10000 iterations ≈ 10-50 ms depending on CPU speed; the randomness
        # of the duration is what matters, not exact timing.
        local work_iters=$(( RANDOM % 40000 + 5000 ))
        local i
        for (( i=0; i<work_iters; i++ )); do
            :
        done

        # Random sleep gap: 5-50 ms
        # Fix for v1 bug: "sleep 0.${gap_ms}" produced wrong values when
        # gap_ms < 100 (e.g., 50 → 0.50 = 500ms instead of 50ms).
        # Using printf %03d ensures correct zero-padding: 50 → 0.050 = 50ms.
        local gap_ms=$(( RANDOM % 46 + 5 ))
        sleep "$(printf '0.%03d' "$gap_ms")"
    done
}

start_noise_injectors() {
    log "Starting per-core CPU noise injectors ($CPU_COUNT cores)"
    for (( core=0; core < CPU_COUNT; core++ )); do
        cpu_noise_injector_core "$core" &
        local pid=$!
        EXCLUDED_PIDS+=("$pid")
        log "  core $core: noise injector pid=$pid"
    done
}

# ── Mitigation 3: Dual-mode detection + kill ─────────────────────────────────
# Two complementary detection strategies:
#
# A) Crossing detection: counts how many times a process's CPU usage crosses
#    the 50% threshold within the window. Catches low-frequency oscillation
#    patterns visible at our sampling rate (< Nyquist/2 ≈ 10 Hz).
#
# B) Sustained-midrange detection: the attack modulates at kHz, which at
#    50 ms sampling appears as stable ~50% CPU with unusually low variance.
#    Normal processes at ~50% CPU have higher variance (bursty I/O, GC, etc.).
#    We flag processes with mean in [35-65%], low variance, AND thread count
#    matching the CPU core count (the attack binds one thread per core with
#    barrier synchronization).
#
# Both modes feed into the same confirmation counter (CONFIRM_WINDOWS
# consecutive detections before kill) to reduce false positives.

is_excluded_pid() {
    local pid=$1
    # Exclude our own script PID
    [[ "$pid" == "$$" ]] && return 0
    # Exclude known child PIDs (noise injectors)
    for ep in "${EXCLUDED_PIDS[@]}"; do
        [[ "$pid" == "$ep" ]] && return 0
    done
    # Exclude any direct child of this script
    local ppid
    ppid=$(awk '{print $4}' "/proc/$pid/stat" 2>/dev/null) || return 1
    [[ "$ppid" == "$$" ]] && return 0
    return 1
}

sample_cpu_ticks() {
    local pid=$1
    [[ -f "/proc/$pid/stat" ]] || return 1
    local fields
    fields=$(cat "/proc/$pid/stat" 2>/dev/null) || return 1
    local utime stime
    utime=$(echo "$fields" | awk '{print $14}')
    stime=$(echo "$fields" | awk '{print $15}')
    echo $(( utime + stime ))
}

count_threads() {
    local pid=$1
    local task_dir="/proc/$pid/task"
    if [[ -d "$task_dir" ]]; then
        ls "$task_dir" 2>/dev/null | wc -l
    else
        echo 1
    fi
}

detect_and_kill() {
    declare -A prev_ticks prev_time sample_buf sample_idx confirm_count
    local iteration=0

    while true; do
        sleep "$SAMPLE_INTERVAL"
        local now
        now=$(date +%s%N)

        while IFS= read -r pid; do
            [[ "$pid" =~ ^[0-9]+$ ]] || continue

            # Skip our own process tree (fixes v1 bug: comment without code)
            is_excluded_pid "$pid" && continue

            local ticks
            ticks=$(sample_cpu_ticks "$pid") || continue

            if [[ -n "${prev_ticks[$pid]}" ]]; then
                local delta_ticks=$(( ticks - prev_ticks[$pid] ))
                local delta_ns=$(( now - prev_time[$pid] ))
                local cpu_pct=0

                if (( delta_ticks > 0 && delta_ns > 0 )); then
                    local hz=100
                    cpu_pct=$(( delta_ticks * 1000000000 * 100 / (hz * delta_ns * CPU_COUNT + 1) ))
                fi

                local idx=${sample_idx[$pid]:-0}
                sample_buf["$pid:$idx"]=$cpu_pct
                sample_idx[$pid]=$(( (idx + 1) % WINDOW_SAMPLES ))

                if (( iteration > WINDOW_SAMPLES )); then
                    # ── Detection A: threshold crossing count ──
                    local crossings=0 prev_above=-1
                    local sum=0 sum_sq=0
                    for (( i=0; i<WINDOW_SAMPLES; i++ )); do
                        local s=${sample_buf["$pid:$i"]:-0}
                        (( sum += s ))
                        (( sum_sq += s * s ))
                        local above=0; (( s > 50 )) && above=1
                        if (( prev_above >= 0 && above != prev_above )); then
                            (( crossings++ ))
                        fi
                        prev_above=$above
                    done

                    # ── Detection B: sustained midrange + low variance ──
                    local mean=$(( sum / WINDOW_SAMPLES ))
                    local variance=$(( sum_sq / WINDOW_SAMPLES - mean * mean ))
                    local sustained_hit=0
                    if (( mean >= SUSTAINED_CPU_LO && mean <= SUSTAINED_CPU_HI && variance <= SUSTAINED_VARIANCE_MAX )); then
                        local nthreads
                        nthreads=$(count_threads "$pid")
                        # The attack spawns exactly nproc threads with barrier sync
                        if (( nthreads >= CPU_COUNT )); then
                            sustained_hit=1
                        fi
                    fi

                    # ── Combine results ──
                    local detected=0
                    local detect_reason=""

                    if (( crossings >= OSCILLATION_THRESHOLD )); then
                        detected=1
                        detect_reason="oscillation(crossings=$crossings)"
                    fi

                    if (( sustained_hit )); then
                        detected=1
                        detect_reason="${detect_reason:+$detect_reason + }sustained_midrange(mean=${mean}%,var=$variance,threads=$nthreads)"
                    fi

                    if (( detected )); then
                        confirm_count[$pid]=$(( ${confirm_count[$pid]:-0} + 1 ))

                        local comm
                        comm=$(cat "/proc/$pid/comm" 2>/dev/null || echo "unknown")

                        log "DETECT: pid=$pid comm=$comm reason=$detect_reason confirm=${confirm_count[$pid]}/$CONFIRM_WINDOWS"

                        if (( confirm_count[$pid] >= CONFIRM_WINDOWS )); then
                            if kill -9 "$pid" 2>/dev/null; then
                                log "KILLED: pid=$pid comm=$comm — $detect_reason — confirmed"
                                echo "[$(date '+%Y-%m-%d %H:%M:%S')] ALERTA: POWER-SUPPLaY — KILLED pid=$pid ($comm) reason=$detect_reason" \
                                    >> /var/log/security-monitor.log 2>/dev/null
                            else
                                log "KILL FAILED: pid=$pid may already be gone"
                            fi
                            unset "confirm_count[$pid]"
                        fi
                    else
                        # Pattern broke — reset confirmation counter
                        confirm_count[$pid]=0
                    fi
                fi
            fi

            prev_ticks[$pid]=$ticks
            prev_time[$pid]=$now

        done < <(ls /proc | grep '^[0-9]')

        (( iteration++ ))
    done
}

# ── Main ────────────────────────────────────────────────────────────────────

EXCLUDED_PIDS+=("$$")
log "POWER-SUPPLaY mitigation v2 starting (pid=$$, cores=$CPU_COUNT)"

harden_cpu_frequency

start_noise_injectors

log "Detector active (interval=${SAMPLE_INTERVAL}s, window=${WINDOW_SAMPLES}, osc_threshold=$OSCILLATION_THRESHOLD, sustained=${SUSTAINED_CPU_LO}-${SUSTAINED_CPU_HI}%/var<=${SUSTAINED_VARIANCE_MAX}, confirm=$CONFIRM_WINDOWS)"
detect_and_kill
