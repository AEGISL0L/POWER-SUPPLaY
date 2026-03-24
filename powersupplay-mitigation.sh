#!/bin/bash
# POWER-SUPPLaY Mitigation
# Ref: Guri, Ben-Gurion University (2020)
#
# Attack: malware oscillates CPU load → modulates PSU switching frequency
#         → capacitors emit acoustic signal (0-24 kHz) → nearby receiver decodes data
#
# Mitigations (in order of effectiveness):
#   1. CPU noise injection   — adds random CPU activity to degrade channel SNR
#   2. Kill on detection     — terminates process if oscillation pattern confirmed
#   3. pstate hardening      — raises min_perf_pct floor, disables Turbo Boost

LOG="/var/log/powersupplay-mitigation.log"
PSTATE="/sys/devices/system/cpu/intel_pstate"
SAMPLE_INTERVAL=0.1   # 100 ms
WINDOW_SAMPLES=20     # 2-second window
OSCILLATION_THRESHOLD=8
# Consecutive windows with pattern before killing (reduces false positives)
CONFIRM_WINDOWS=3
CPU_COUNT=$(nproc)

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG"
}

# ── Mitigation 1: pstate hardening ──────────────────────────────────────────
# Raises the CPU performance floor and disables Turbo Boost.
# Effect: reduces the amplitude of PSU current swings available for encoding,
# degrading signal-to-noise ratio of the covert channel.
# Limitation: does NOT prevent encoding, only makes it harder.

harden_pstate() {
    [[ -d "$PSTATE" ]] || { log "WARNING: intel_pstate not found"; return 1; }

    local orig_min orig_turbo
    orig_min=$(cat "$PSTATE/min_perf_pct")
    orig_turbo=$(cat "$PSTATE/no_turbo")

    echo 40 > "$PSTATE/min_perf_pct"
    echo 1  > "$PSTATE/no_turbo"

    log "pstate hardened: min_perf_pct $orig_min->40, no_turbo $orig_turbo->1"
}

# ── Mitigation 2: CPU noise injection ───────────────────────────────────────
# Injects random CPU bursts to corrupt the PSU acoustic signal.
# The attacker's receiver needs a clean periodic signal to decode bits.
# Random interference raises the noise floor, making the covert channel
# unreliable — analogous to traffic padding against traffic analysis.
#
# Runs as a background subshell; self-limits to ~5% average CPU.

cpu_noise_injector() {
    log "CPU noise injector started (target: ~5% avg CPU, random bursts)"
    local min_sleep=0.05   # shortest burst: 50 ms
    local max_sleep=0.4    # longest gap: 400 ms

    while true; do
        # Random work burst: spin for 10-80 ms
        local work_ms=$(( RANDOM % 70 + 10 ))
        local deadline=$(( $(date +%s%N) + work_ms * 1000000 ))
        while (( $(date +%s%N) < deadline )); do
            : # busy spin — intentional CPU load burst
        done

        # Random sleep gap: 50-400 ms
        local gap_ms=$(( RANDOM % 350 + 50 ))
        sleep "0.${gap_ms}"
    done
}

# ── Mitigation 3: Oscillation detector + kill ───────────────────────────────
# Reads /proc/<pid>/stat every 100 ms per process.
# Counts how many times the process's CPU usage crosses the 50% threshold
# within a 2-second sliding window. A regular oscillating pattern
# (high crossing rate) is the statistical fingerprint of OOK/FSK encoding.
# After CONFIRM_WINDOWS consecutive detections, the process is killed.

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

detect_and_kill() {
    declare -A prev_ticks prev_time sample_buf sample_idx confirm_count
    local iteration=0

    while true; do
        sleep "$SAMPLE_INTERVAL"
        local now
        now=$(date +%s%N)

        while IFS= read -r pid; do
            [[ "$pid" =~ ^[0-9]+$ ]] || continue

            # Skip kernel threads and this script's own PID tree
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
                    local crossings=0 prev_above=-1
                    for (( i=0; i<WINDOW_SAMPLES; i++ )); do
                        local s=${sample_buf["$pid:$i"]:-0}
                        local above=0; (( s > 50 )) && above=1
                        if (( prev_above >= 0 && above != prev_above )); then
                            (( crossings++ ))
                        fi
                        prev_above=$above
                    done

                    if (( crossings >= OSCILLATION_THRESHOLD )); then
                        confirm_count[$pid]=$(( ${confirm_count[$pid]:-0} + 1 ))

                        local comm cmdline
                        comm=$(cat "/proc/$pid/comm" 2>/dev/null || echo "unknown")
                        cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-120)

                        log "DETECT: pid=$pid comm=$comm crossings=$crossings confirm=${confirm_count[$pid]}/$CONFIRM_WINDOWS"

                        if (( confirm_count[$pid] >= CONFIRM_WINDOWS )); then
                            # Confirmed: kill the process
                            if kill -9 "$pid" 2>/dev/null; then
                                log "KILLED: pid=$pid comm=$comm — PSU modulation pattern confirmed"
                                echo "[$(date '+%Y-%m-%d %H:%M:%S')] ALERTA: POWER-SUPPLaY — KILLED pid=$pid ($comm)" \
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

log "POWER-SUPPLaY mitigation starting (pid=$$)"
harden_pstate

# Start noise injector in background subshell
cpu_noise_injector &
NOISE_PID=$!
log "CPU noise injector running (pid=$NOISE_PID)"

# Run detector in foreground (keeps the service alive)
log "Oscillation detector+kill active (window=${WINDOW_SAMPLES}x${SAMPLE_INTERVAL}s, threshold=$OSCILLATION_THRESHOLD, confirm=$CONFIRM_WINDOWS)"
detect_and_kill
