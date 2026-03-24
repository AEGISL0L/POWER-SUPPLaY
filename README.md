# POWER-SUPPLaY Mitigation Service

Servicio de mitigacion para el ataque de canal encubierto acustico **POWER-SUPPLaY**, descubierto por Mordechai Guri en la Universidad Ben-Gurion del Negev (2020).

---

## Tabla de contenidos

- [Descripcion del ataque](#descripcion-del-ataque)
- [Como funciona el ataque](#como-funciona-el-ataque)
- [Estrategias de mitigacion](#estrategias-de-mitigacion)
  - [Mitigacion 1: Endurecimiento de pstate](#mitigacion-1-endurecimiento-de-pstate)
  - [Mitigacion 2: Inyeccion de ruido en CPU](#mitigacion-2-inyeccion-de-ruido-en-cpu)
  - [Mitigacion 3: Detector de oscilaciones + kill](#mitigacion-3-detector-de-oscilaciones--kill)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Requisitos](#requisitos)
- [Instalacion](#instalacion)
- [Uso](#uso)
- [Configuracion de parametros](#configuracion-de-parametros)
- [Logs y monitoreo](#logs-y-monitoreo)
- [Hardening del servicio systemd](#hardening-del-servicio-systemd)
- [Limitaciones](#limitaciones)
- [Referencias](#referencias)

---

## Descripcion del ataque

**POWER-SUPPLaY** es un ataque de exfiltracion de datos que permite extraer informacion de sistemas air-gapped (aislados de la red) utilizando las emisiones acusticas de la fuente de poder (PSU) de la computadora como canal encubierto.

El ataque fue publicado en el paper:

> Guri, M. (2020). *"POWER-SUPPLaY: Leaking Data from Air-Gapped Systems by Turning the Power-Supply Into a Speaker"*
> https://eprint.iacr.org/2020/516.pdf

A diferencia de otros ataques acusticos que usan bocinas o ventiladores, POWER-SUPPLaY explota los condensadores ceramicos dentro de la fuente de poder, que producen vibraciones audibles (efecto piezoeléctrico) cuando la frecuencia de conmutacion del regulador cambia en respuesta a variaciones de carga.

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
  usando OOK/FSK                                 microfono) decodifica datos
```

### Detalles tecnicos del canal encubierto

| Parametro | Valor |
|---|---|
| **Rango de frecuencia** | 0 - 24 kHz (incluye ultrasonico) |
| **Modulacion** | OOK (On-Off Keying) / FSK (Frequency-Shift Keying) |
| **Tasa de transferencia** | Hasta 50 bit/s |
| **Distancia efectiva** | Hasta 5 metros (depende del PSU y ruido ambiental) |
| **Componente explotado** | Condensadores ceramicos MLCC del PSU |
| **Mecanismo fisico** | Efecto piezoelectrico inverso en condensadores |

### Fases del ataque

1. **Infeccion**: El malware se instala en el sistema air-gapped (via USB, supply chain, insider, etc.)
2. **Codificacion**: El malware codifica los datos a exfiltrar en un patron binario (OOK o FSK)
3. **Modulacion**: Para cada bit, el malware alterna la carga del CPU entre alta y baja, generando oscilaciones de corriente
4. **Emision acustica**: Las oscilaciones de corriente provocan variaciones en la frecuencia de conmutacion del PSU, causando vibraciones en los condensadores
5. **Recepcion**: Un dispositivo cercano (smartphone comprometido, microfono oculto) captura la senal acustica
6. **Decodificacion**: El receptor aplica FFT/filtros y decodifica los bits originales

---

## Estrategias de mitigacion

El script implementa **tres capas de defensa** complementarias, ordenadas por efectividad:

### Mitigacion 1: Endurecimiento de pstate

**Funcion**: `harden_pstate()`

Modifica los parametros del driver `intel_pstate` del kernel para reducir la amplitud de las oscilaciones de corriente disponibles para el atacante.

**Acciones**:
- Eleva `min_perf_pct` a **40%** (el CPU nunca baja de 40% de rendimiento)
- Deshabilita **Turbo Boost** (`no_turbo=1`)

**Efecto**: Al mantener el CPU en un rango de rendimiento mas estrecho, la diferencia de corriente entre los estados "alto" y "bajo" que el malware puede generar se reduce significativamente. Esto degrada la relacion senal-ruido (SNR) del canal encubierto.

**Ruta sysfs**:
```
/sys/devices/system/cpu/intel_pstate/min_perf_pct  -->  40
/sys/devices/system/cpu/intel_pstate/no_turbo      -->  1
```

**Limitacion**: No impide la codificacion por completo; solo reduce la amplitud de la senal.

---

### Mitigacion 2: Inyeccion de ruido en CPU

**Funcion**: `cpu_noise_injector()`

Ejecuta rafagas aleatorias de carga CPU en segundo plano para corromper la senal acustica del PSU.

**Comportamiento**:
- **Rafaga de trabajo**: spin activo durante 10-80 ms (aleatorio)
- **Pausa**: sleep de 50-400 ms (aleatorio)
- **Consumo promedio**: ~5% CPU

**Efecto**: El receptor del atacante necesita una senal periodica limpia para decodificar los bits. La interferencia aleatoria eleva el piso de ruido, haciendo que el canal encubierto sea poco fiable. Es analogo al *traffic padding* que se usa contra ataques de analisis de trafico en redes.

**Diagrama de la inyeccion**:
```
CPU %
100|    ██             ██                    ██
 80|    ██    ██       ██                    ██   ██
 60|    ██    ██       ██        ██          ██   ██
 40|    ██    ██       ██        ██          ██   ██
 20|____██____██_______██________██__________██___██____
    t=0     0.2s     0.5s      0.8s        1.2s  1.4s
         [rafaga] [pausa] [rafaga] [pausa] [rafaga]
         aleatorio        aleatorio        aleatorio
```

---

### Mitigacion 3: Detector de oscilaciones + kill

**Funciones**: `sample_cpu_ticks()` y `detect_and_kill()`

Monitorea activamente todos los procesos del sistema buscando patrones de oscilacion de CPU compatibles con codificacion OOK/FSK.

**Algoritmo de deteccion**:

1. Cada **100 ms** (`SAMPLE_INTERVAL`), lee `/proc/<pid>/stat` de cada proceso
2. Calcula el porcentaje de uso de CPU por proceso (campos `utime` + `stime`)
3. En una ventana deslizante de **2 segundos** (`WINDOW_SAMPLES=20`), cuenta cuantas veces el uso de CPU cruza el umbral del **50%**
4. Si los cruces superan el umbral (`OSCILLATION_THRESHOLD=8`), marca una deteccion
5. Si se confirma la deteccion durante **3 ventanas consecutivas** (`CONFIRM_WINDOWS=3`), termina el proceso con `kill -9`

**Diagrama del algoritmo de deteccion**:
```
CPU % del proceso sospechoso:

100|  █   █   █   █   █   █   █   █   █   █
 50|--+---+---+---+---+---+---+---+---+---+--- umbral
  0|█   █   █   █   █   █   █   █   █   █
   |<------------- ventana 2s ------------->|
   cruces del umbral: 18  -->  >= 8  -->  DETECCION

   [ventana 1: DETECT] [ventana 2: DETECT] [ventana 3: DETECT] --> KILL -9
```

**Reduccion de falsos positivos**: El sistema de confirmacion de 3 ventanas consecutivas evita terminar procesos que tienen picos de CPU legitimos pero no sostenidos. Si el patron se rompe en cualquier ventana, el contador de confirmacion se reinicia a 0.

---

## Estructura del proyecto

```
power-supplay/
├── powersupplay-mitigation.sh        # Script principal de mitigacion
├── powersupplay-mitigation.service   # Unit file de systemd
└── README.md                         # Este archivo
```

| Archivo | Descripcion |
|---|---|
| `powersupplay-mitigation.sh` | Script Bash que implementa las tres capas de mitigacion. Se ejecuta como daemon a traves de systemd. |
| `powersupplay-mitigation.service` | Archivo de unidad systemd que define como se ejecuta, reinicia y asegura el servicio. |

---

## Requisitos

### Sistema operativo
- Linux con systemd
- Kernel con soporte para `/proc/<pid>/stat`

### Hardware
- CPU Intel con driver `intel_pstate` (para la mitigacion de pstate)
  - Si `intel_pstate` no esta disponible, el script registra un WARNING y continua con las otras dos mitigaciones

### Software
- Bash 4.0+ (requiere arrays asociativos `declare -A`)
- Utilidades estandar: `nproc`, `awk`, `date`, `tee`, `tr`, `cut`

### Permisos
- **Root** (necesario para escribir en `/sys/devices/system/cpu/intel_pstate/` y para `kill -9` de procesos arbitrarios)

---

## Instalacion

### 1. Copiar el script al sistema

```bash
sudo cp powersupplay-mitigation.sh /usr/local/bin/powersupplay-mitigation.sh
sudo chmod +x /usr/local/bin/powersupplay-mitigation.sh
```

### 2. Instalar el unit file de systemd

```bash
sudo cp powersupplay-mitigation.service /etc/systemd/system/
sudo systemctl daemon-reload
```

### 3. Habilitar e iniciar el servicio

```bash
sudo systemctl enable powersupplay-mitigation.service
sudo systemctl start powersupplay-mitigation.service
```

### 4. Verificar que esta corriendo

```bash
sudo systemctl status powersupplay-mitigation.service
```

Salida esperada:
```
● powersupplay-mitigation.service - POWER-SUPPLaY Mitigation (Ben-Gurion 2020)
     Loaded: loaded (/etc/systemd/system/powersupplay-mitigation.service; enabled; ...)
     Active: active (running) since ...
```

---

## Uso

### Comandos basicos del servicio

```bash
# Ver estado del servicio
sudo systemctl status powersupplay-mitigation.service

# Iniciar el servicio
sudo systemctl start powersupplay-mitigation.service

# Detener el servicio
sudo systemctl stop powersupplay-mitigation.service

# Reiniciar el servicio
sudo systemctl restart powersupplay-mitigation.service

# Habilitar inicio automatico en boot
sudo systemctl enable powersupplay-mitigation.service

# Deshabilitar inicio automatico
sudo systemctl disable powersupplay-mitigation.service
```

### Ver logs en tiempo real

```bash
# Log del servicio via journald
sudo journalctl -u powersupplay-mitigation.service -f

# Log propio del script
sudo tail -f /var/log/powersupplay-mitigation.log

# Log de alertas de seguridad (procesos terminados)
sudo tail -f /var/log/security-monitor.log
```

---

## Configuracion de parametros

Los parametros se definen como variables al inicio del script `powersupplay-mitigation.sh`:

| Variable | Valor por defecto | Descripcion |
|---|---|---|
| `SAMPLE_INTERVAL` | `0.1` | Intervalo de muestreo en segundos (100 ms) |
| `WINDOW_SAMPLES` | `20` | Muestras por ventana de analisis (20 x 0.1s = 2s) |
| `OSCILLATION_THRESHOLD` | `8` | Cruces minimos del umbral 50% para considerar oscilacion |
| `CONFIRM_WINDOWS` | `3` | Ventanas consecutivas con patron antes de ejecutar kill |
| `LOG` | `/var/log/powersupplay-mitigation.log` | Ruta del archivo de log |
| `PSTATE` | `/sys/devices/system/cpu/intel_pstate` | Ruta sysfs del driver pstate |

### Ajuste de sensibilidad

**Mas agresivo** (detecta mas rapido, mayor riesgo de falsos positivos):
```bash
OSCILLATION_THRESHOLD=6
CONFIRM_WINDOWS=2
```

**Mas conservador** (menos falsos positivos, deteccion mas lenta):
```bash
OSCILLATION_THRESHOLD=10
CONFIRM_WINDOWS=5
```

---

## Logs y monitoreo

El servicio genera registros en dos archivos:

### `/var/log/powersupplay-mitigation.log`

Log principal del servicio. Registra:
- Inicio del servicio
- Estado del endurecimiento pstate
- Inicio del inyector de ruido
- Detecciones de patrones sospechosos
- Procesos terminados

Formato de ejemplo:
```
[2026-03-23 20:06:38] POWER-SUPPLaY mitigation starting (pid=1840)
[2026-03-23 20:06:38] pstate hardened: min_perf_pct 20->40, no_turbo 0->1
[2026-03-23 20:06:38] CPU noise injector started (target: ~5% avg CPU, random bursts)
[2026-03-23 20:06:38] CPU noise injector running (pid=1858)
[2026-03-23 20:06:38] Oscillation detector+kill active (window=20x0.1s, threshold=8, confirm=3)
[2026-03-23 21:14:02] DETECT: pid=5923 comm=suspicious crossings=12 confirm=1/3
[2026-03-23 21:14:04] DETECT: pid=5923 comm=suspicious crossings=14 confirm=2/3
[2026-03-23 21:14:06] DETECT: pid=5923 comm=suspicious crossings=11 confirm=3/3
[2026-03-23 21:14:06] KILLED: pid=5923 comm=suspicious -- PSU modulation pattern confirmed
```

### `/var/log/security-monitor.log`

Log de alertas criticas. Solo registra procesos que fueron efectivamente terminados:
```
[2026-03-23 21:14:06] ALERTA: POWER-SUPPLaY -- KILLED pid=5923 (suspicious)
```

---

## Hardening del servicio systemd

El unit file aplica las siguientes directivas de seguridad para proteger el propio servicio de mitigacion:

| Directiva | Valor | Efecto |
|---|---|---|
| `NoNewPrivileges` | yes | Impide que el proceso o sus hijos escalen privilegios |
| `ProtectHome` | yes | Monta `/home`, `/root` y `/run/user` como solo lectura |
| `PrivateTmp` | yes | Usa un namespace privado para `/tmp` y `/var/tmp` |
| `ProtectKernelModules` | yes | Impide cargar/descargar modulos del kernel |
| `ProtectControlGroups` | yes | Monta `/sys/fs/cgroup` como solo lectura |
| `RestrictRealtime` | yes | Impide el uso de scheduling en tiempo real |
| `RestrictSUIDSGID` | yes | Impide la creacion de archivos SUID/SGID |
| `LockPersonality` | yes | Bloquea el cambio de dominio de ejecucion |
| `ReadWritePaths` | (especificas) | Solo permite escritura en las rutas necesarias |

**Rutas con escritura permitida**:
- `/sys/devices/system/cpu/intel_pstate` (para ajustar pstate)
- `/var/log` (para escribir logs)

Ademas, el servicio se configura con:
- `Restart=always` y `RestartSec=5`: se reinicia automaticamente ante cualquier fallo
- `User=root`: ejecuta como root (necesario para pstate y kill)
- `Type=simple`: el proceso principal se mantiene en primer plano

---

## Limitaciones

1. **Solo CPUs Intel con `intel_pstate`**: La mitigacion de endurecimiento pstate no funciona en CPUs AMD o en sistemas que usen el driver `acpi-cpufreq`. Las otras dos mitigaciones (ruido y deteccion) siguen funcionando.

2. **Impacto en rendimiento**: Deshabilitar Turbo Boost y elevar el piso de rendimiento a 40% reduce la eficiencia energetica y el rendimiento pico del sistema. El inyector de ruido consume ~5% de CPU adicional.

3. **Evasion sofisticada**: Un atacante avanzado podria usar modulaciones de baja amplitud o frecuencias fuera del rango de deteccion, o distribuir la codificacion entre multiples procesos para evitar el umbral de cruces.

4. **Falsos positivos**: Cargas de trabajo legitimamente oscilantes (benchmarks, compilaciones intermitentes, algunos servidores web bajo carga variable) podrian disparar la deteccion. Ajustar `OSCILLATION_THRESHOLD` y `CONFIRM_WINDOWS` segun el entorno.

5. **Muestreo por proceso**: El detector analiza procesos individuales via `/proc/<pid>/stat`. No detecta ataques coordinados entre multiples procesos que individualmente no superan el umbral.

6. **Overhead de muestreo**: En sistemas con miles de procesos, el ciclo de muestreo de 100 ms podria tomar mas tiempo del esperado, reduciendo la precision temporal.

---

## Referencias

- Guri, M. (2020). *"POWER-SUPPLaY: Leaking Data from Air-Gapped Systems by Turning the Power-Supply Into a Speaker"*. Cryptology ePrint Archive, Report 2020/516.
  https://eprint.iacr.org/2020/516.pdf

- Ben-Gurion University Cyber Security Research Center:
  https://cyber.bgu.ac.il/

- Intel pstate driver documentation:
  https://www.kernel.org/doc/html/latest/admin-guide/pm/intel_pstate.html

- Documentacion de systemd unit files:
  https://www.freedesktop.org/software/systemd/man/systemd.service.html
