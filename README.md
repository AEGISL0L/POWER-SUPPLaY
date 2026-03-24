# POWER-SUPPLaY Mitigation Daemon

Daemon de mitigacion para el ataque de canal encubierto acustico **POWER-SUPPLaY**, descubierto por Mordechai Guri en la Universidad Ben-Gurion del Negev (2020).

---

## Tabla de contenidos

- [Descripcion del ataque](#descripcion-del-ataque)
- [Como funciona el ataque](#como-funciona-el-ataque)
- [Arquitectura del daemon](#arquitectura-del-daemon)
- [Tres modos de deteccion](#tres-modos-de-deteccion)
- [Estrategias de mitigacion](#estrategias-de-mitigacion)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Requisitos](#requisitos)
- [Compilacion](#compilacion)
- [Instalacion](#instalacion)
- [Uso](#uso)
- [Logs y monitoreo](#logs-y-monitoreo)
- [Degradacion graceful](#degradacion-graceful)
- [Hardening del servicio systemd](#hardening-del-servicio-systemd)
- [Mejoras sobre bash v2](#mejoras-sobre-bash-v2)
- [Limitaciones](#limitaciones)
- [Referencias](#referencias)

---

## Descripcion del ataque

**POWER-SUPPLaY** es un ataque de exfiltracion de datos que permite extraer informacion de sistemas air-gapped (aislados de la red) utilizando las emisiones acusticas de la fuente de poder (PSU) de la computadora como canal encubierto.

El ataque fue publicado en el paper:

> Guri, M. (2020). *"POWER-SUPPLaY: Leaking Data from Air-Gapped Systems by Turning the Power-Supply Into a Speaker"*
> https://eprint.iacr.org/2020/516.pdf

A diferencia de otros ataques acusticos que usan bocinas o ventiladores, POWER-SUPPLaY explota los condensadores ceramicos dentro de la fuente de poder, que producen vibraciones audibles (efecto piezoelectrico) cuando la frecuencia de conmutacion del regulador cambia en respuesta a variaciones de carga.

## Como funciona el ataque

El ataque sigue esta cadena de exfiltracion:

```
Malware en CPU  -->  Oscila carga del CPU  -->  Modula frecuencia de conmutacion del PSU
       |                                                     |
       |                                                     v
       |                                        Condensadores del PSU emiten
       |                                        senal acustica (0-24 kHz)
       |                                                     |
       v                                                     v
  Datos codificados                              Receptor cercano (smartphone,
  usando OOK/FSK/OFDM                           microfono) decodifica datos
```

### Detalles tecnicos del canal encubierto

| Parametro | Valor |
|---|---|
| **Rango de frecuencia** | 0 - 24 kHz (incluye ultrasonico) |
| **Modulacion** | OOK / FSK / OFDM (un sub-carrier por core) |
| **Tasa de transferencia** | Hasta 50 bit/s |
| **Distancia efectiva** | Hasta 5 metros (depende del PSU y ruido ambiental) |
| **Componente explotado** | Condensadores ceramicos MLCC del PSU |
| **Mecanismo fisico** | Efecto piezoelectrico inverso en condensadores |

---

## Arquitectura del daemon

```
main()
  ├── harden_cpu_frequency()       // una vez al inicio (sysfs writes)
  ├── noise_injector_start()       // N threads (1 por core, pinned)
  ├── rapl_monitor_start()         // 1 thread: RAPL + HW perf counters
  └── process_detector_run()       // thread principal: escaneo /proc + kill
```

El daemon esta implementado en C y usa directamente las APIs del kernel Linux:
- `perf_event_open()` para RAPL energy y hardware performance counters
- `pthread_setaffinity_np()` para pinning de threads a cores
- `/dev/urandom` para CSPRNG
- `clock_gettime(CLOCK_MONOTONIC)` para timing preciso

---

## Tres modos de deteccion

### Modo A — RAPL Energy (primario)

- `perf_event_open()` lee energy-pkg cada 1ms (1 kHz)
- Buffer circular de 2000 deltas de energia (ventana 2s)
- Goertzel scan sobre 25 bins (20-480 Hz) para detectar periodicidad
- Umbral: peak-to-mean ratio > 4.0 = anomalia
- Fundamento: la modulacion kHz del ataque crea aliasing periodico al muestrear a 1 kHz

### Modo B — Hardware Performance Counters (complementario)

- `perf_event_open()` para CPU_CYCLES e INSTRUCTIONS per-core
- Calcula IPC (instructions/cycle) cada 50ms por core
- Ataque: IPC estable (~1.0-2.0, varianza < 0.01) en todos los cores
- Workloads normales: IPC variable (cache misses, I/O, branches)

### Modo C — Heuristicas de proceso (mejorado del bash v2)

- Escaneo `/proc/<pid>/stat` cada 50ms
- CPU sostenido 35-65%, varianza baja, threads >= nproc, pocos context switches voluntarios
- Cuando Modo A o B detectan anomalia: umbrales se relajan (20-80%, threads >= 2)
- 3 ventanas consecutivas confirmadas → `kill -9`

**Interaccion**: A y B detectan anomalia a nivel sistema; C identifica y mata el proceso responsable. C puede actuar independientemente si A/B no estan disponibles.

---

## Estrategias de mitigacion

### Mitigacion 1: Fijacion de frecuencia del CPU

Reduce el rango dinamico de frecuencia/voltaje del CPU para minimizar la amplitud de las oscilaciones de corriente que el atacante puede generar en el PSU.

**Estrategia A: intel_pstate**
- Fija `min_perf_pct` a **85%** y `max_perf_pct` a **90%** (banda de solo 5%)
- Deshabilita **Turbo Boost** (`no_turbo=1`)

**Estrategia B: cpufreq governor (fallback para AMD, acpi-cpufreq, etc.)**
- Establece governor `powersave` en todos los cores
- Fija `scaling_max_freq = scaling_min_freq` para bloquear la frecuencia completamente

### Mitigacion 2: Inyeccion de ruido en CPU (por core)

Ejecuta rafagas aleatorias de carga CPU **en cada core del sistema** usando threads POSIX pinneados con `pthread_setaffinity_np()`. Cada thread genera:
- **Rafaga de trabajo**: busy-loop aritmetico durante ~1-20 ms (aleatorio via `/dev/urandom`)
- **Pausa**: sleep de 5-50 ms (aleatorio, timing via `clock_gettime`)

### Mitigacion 3: Deteccion triple + kill

Los tres modos de deteccion (A, B, C) operan en conjunto. Las detecciones alimentan un contador de confirmacion por proceso. Despues de 3 ventanas consecutivas con patron confirmado, el proceso se termina con `kill -9`.

---

## Estructura del proyecto

```
power-supplay/
├── src/
│   ├── main.c              # Entry point, signal handling, orquestacion
│   ├── cpu_hardening.c/h   # Fijacion de frecuencia (intel_pstate + cpufreq)
│   ├── noise_injector.c/h  # Inyeccion de ruido per-core (pthread + urandom)
│   ├── rapl_monitor.c/h    # RAPL energy + HW perf counters (perf_event_open)
│   ├── process_detector.c/h # Escaneo /proc, heuristicas, kill
│   ├── goertzel.c/h        # Analisis espectral single-bin DFT
│   └── logging.c/h         # Logging thread-safe a doble archivo
├── Makefile                 # gcc, -lpthread -lm
├── .github/workflows/
│   └── build.yml            # Build + release en tags v*
├── powersupplay-mitigation.service  # Unit file de systemd
├── powersupplay-mitigation.sh       # Script bash legacy (v2)
└── README.md
```

---

## Requisitos

### Sistema operativo
- Linux con systemd (cualquier distribucion: Ubuntu, openSUSE, Fedora, Arch, etc.)
- Kernel >= 4.3 con soporte para `/proc/<pid>/stat`

### Hardware
- CPU Intel con driver `intel_pstate` (para fijacion via pstate)
- **O** cualquier CPU con soporte `cpufreq` (AMD, acpi-cpufreq, etc.)
- Para Modo A: soporte RAPL en el kernel (`/sys/bus/event_source/devices/power/`)
- Para Modo B: hardware performance counters (disponible en la mayoria de CPUs x86)

### Compilacion
- `gcc` (o cualquier compilador C11)
- `make`
- `libpthread` y `libm` (incluidos en glibc)

### Permisos
- **Root** o capabilities `CAP_PERFMON`, `CAP_SYS_PTRACE`, `CAP_KILL`
- Si `perf_event_paranoid > 1`, Modos A y B se deshabilitan (graceful degradation)

---

## Compilacion

```bash
# Compilar
make

# Compilar y verificar
make clean && make
```

El binario resultante es `powersupplay-mitigationd`.

---

## Instalacion

### 1. Compilar e instalar

```bash
make
sudo make install
```

Esto copia el binario a `/usr/local/bin/` y el service file a `/etc/systemd/system/`.

### 2. Habilitar e iniciar el servicio

```bash
sudo systemctl daemon-reload
sudo systemctl enable powersupplay-mitigation.service
sudo systemctl start powersupplay-mitigation.service
```

### 3. Verificar que esta corriendo

```bash
sudo systemctl status powersupplay-mitigation.service
```

### Desinstalacion

```bash
sudo systemctl stop powersupplay-mitigation.service
sudo systemctl disable powersupplay-mitigation.service
sudo make uninstall
```

---

## Uso

### Comandos basicos del servicio

```bash
# Ver estado del servicio
sudo systemctl status powersupplay-mitigation.service

# Iniciar / detener / reiniciar
sudo systemctl start powersupplay-mitigation.service
sudo systemctl stop powersupplay-mitigation.service
sudo systemctl restart powersupplay-mitigation.service

# Habilitar / deshabilitar inicio automatico
sudo systemctl enable powersupplay-mitigation.service
sudo systemctl disable powersupplay-mitigation.service
```

### Ver logs en tiempo real

```bash
# Log del servicio via journald
sudo journalctl -u powersupplay-mitigation.service -f

# Log propio del daemon
sudo tail -f /var/log/powersupplay-mitigation.log

# Log de alertas de seguridad
sudo tail -f /var/log/security-monitor.log
```

---

## Logs y monitoreo

### `/var/log/powersupplay-mitigation.log`

Log principal. Ejemplo:
```
[2026-03-24 10:00:01] INFO: POWER-SUPPLaY mitigation daemon starting (pid=1840, cores=4)
[2026-03-24 10:00:01] INFO: intel_pstate hardened: min_perf_pct 20->85, max_perf_pct 100->90, no_turbo 0->1
[2026-03-24 10:00:01] INFO: Mode A: RAPL energy monitoring active (type=14 config=0x1)
[2026-03-24 10:00:01] INFO: Mode B: IPC monitoring active on 4/4 cores
[2026-03-24 10:00:01] INFO: Starting per-core CPU noise injectors (4 cores)
[2026-03-24 11:22:03] WARN: Mode A: spectral anomaly detected (ratio=6.2, peak=120 Hz)
[2026-03-24 11:22:03] WARN: DETECT: pid=5923 comm=suspicious reason=sustained_midrange(mean=49%,var=12,threads=4) confirm=1/3 [relaxed]
[2026-03-24 11:22:07] INFO: KILLED: pid=5923 comm=suspicious — sustained_midrange — confirmed
```

### `/var/log/security-monitor.log`

Solo alertas criticas (procesos terminados):
```
[2026-03-24 11:22:07] ALERTA: POWER-SUPPLaY — KILLED pid=5923 (suspicious) reason=sustained_midrange(mean=50%,var=10,threads=4)
```

---

## Degradacion graceful

El daemon esta disenado para funcionar incluso cuando los recursos del kernel no estan disponibles:

| Componente fallido | Impacto | Modos activos |
|---|---|---|
| RAPL no disponible | Sin Modo A | B + C |
| perf_event denegado | Sin A ni B | C solo (equivalente a bash v2 mejorado) |
| intel_pstate ausente | Sin pstate pinning | cpufreq fallback + ruido + deteccion |
| Todo excepto Modo C | Peor caso | Heuristicas de proceso (nunca inoperante) |

---

## Hardening del servicio systemd

| Directiva | Valor | Efecto |
|---|---|---|
| `AmbientCapabilities` | CAP_PERFMON CAP_SYS_PTRACE CAP_KILL | Capabilities minimas necesarias |
| `NoNewPrivileges` | yes | Impide escalacion de privilegios |
| `ProtectHome` | yes | `/home`, `/root` como solo lectura |
| `PrivateTmp` | yes | Namespace privado para `/tmp` |
| `ProtectKernelModules` | yes | Impide cargar/descargar modulos |
| `ProtectControlGroups` | yes | `/sys/fs/cgroup` solo lectura |
| `RestrictRealtime` | yes | Impide scheduling en tiempo real |
| `RestrictSUIDSGID` | yes | Impide archivos SUID/SGID |
| `LockPersonality` | yes | Bloquea cambio de dominio de ejecucion |

---

## Mejoras sobre bash v2

| Aspecto | Bash v2 | C daemon |
|---------|---------|----------|
| Muestreo RAPL | No disponible | 1 kHz via `perf_event_open` |
| Analisis espectral | No | Goertzel en 25 bins cada 2s |
| IPC monitoring | No | Per-core via HW perf counters |
| Noise timing | `date +%s%N` (fork por iteracion) | `clock_gettime(CLOCK_MONOTONIC)` (syscall) |
| PRNG | `$RANDOM` (LCG predecible) | `/dev/urandom` (CSPRNG) |
| CPU affinity | `taskset` (puede no existir) | `pthread_setaffinity_np()` |
| Overhead /proc scan | bash string ops + awk | C `read()` + `sscanf()` |
| Deteccion | 2 modos (cruces + sustained) | 3 modos (RAPL + IPC + heuristicas) |

---

## Limitaciones

1. **Impacto en rendimiento**: Fijar la frecuencia del CPU a una banda estrecha reduce el rendimiento pico. Los inyectores de ruido per-core consumen CPU adicional.

2. **Evasion sofisticada**: Un atacante avanzado podria usar modulaciones de muy baja amplitud, distribuir la codificacion entre multiples procesos no relacionados, o usar spread-spectrum.

3. **Falsos positivos en Modo C**: Cargas de trabajo que mantengan ~50% de CPU estable con muchos threads podrian disparar la deteccion.

4. **RAPL no universal**: Algunos sistemas (VMs, CPUs antiguos, ARM) no exponen RAPL. El daemon degrada a Modo C automaticamente.

5. **perf_event_paranoid**: Si el kernel tiene `perf_event_paranoid >= 2` (default en muchas distros), se necesita `CAP_PERFMON` o ajustar el sysctl. Sin esto, solo Modo C funciona.

6. **Ataques multi-proceso coordinados**: El detector analiza procesos individuales. Un ataque distribuido entre N procesos independientes podria evadir deteccion.

---

## Referencias

- Guri, M. (2020). *"POWER-SUPPLaY: Leaking Data from Air-Gapped Systems by Turning the Power-Supply Into a Speaker"*. Cryptology ePrint Archive, Report 2020/516.
  https://eprint.iacr.org/2020/516.pdf

- Ben-Gurion University Cyber Security Research Center:
  https://cyber.bgu.ac.il/

- Linux `perf_event_open` man page:
  https://man7.org/linux/man-pages/man2/perf_event_open.2.html

- Intel RAPL (Running Average Power Limit):
  https://www.kernel.org/doc/html/latest/power/powercap/powercap.html

- Intel pstate driver documentation:
  https://www.kernel.org/doc/html/latest/admin-guide/pm/intel_pstate.html

- Linux cpufreq governor documentation:
  https://www.kernel.org/doc/html/latest/admin-guide/pm/cpufreq.html
