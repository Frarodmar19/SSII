# PAI-5 · RedTeamPro — Reparto de trabajo por roles (Grupo 20 "Security Team")

**Asignatura:** Seguridad en Sistemas Informáticos y en Internet (SSII)
**Equipo:** Francisco Javier Rodríguez Martín · Ricardo Guisado Arenas · Álvaro Morillo Navajas
**Entregable:** `PAI5-ST20.zip` por Enseñanza Virtual · **Fecha límite:** miércoles 16 de diciembre 2026, 23:59
**Metodología:** NIST SP 800-115 · **Marco de TTPs:** MITRE ATT&CK

---

## 0. Decisiones de equipo antes de repartir (hacedlo juntos, 1 sesión)

Estas cuatro decisiones condicionan todo lo demás, así que cerradlas antes de empezar cada uno con su rol.

1. **Máquina objetivo.** El enunciado obliga a elegir una **distinta a la del estudio de caso** (ese usa Metasploitable3 + ProFTPd `CVE-2015-3306`). La propuesta de este reparto es **Metasploitable2**, porque:
   - Da varias vulnerabilidades críticas e independientes → cubrís el mínimo de **2 vulnerabilidades distintas** con margen.
   - Tiene rutas claras de **escalada a root** reproducibles.
   - Arranca en VirtualBox/VMware sin complicaciones (en Apple Silicon va emulada y lenta; si alguien va con M1/M2, que monte el laboratorio en un equipo Intel o use una objetivo ligera).
   - Alternativa si queréis algo menos "de manual": una boot2root de VulnHub (Kioptrix, etc.). Si cambiáis de objetivo, el esqueleto de roles sigue valiendo, solo cambian los CVE concretos.

2. **Hipervisor y red.** VirtualBox con **red solo-anfitrión (host-only) / privada, sin salida a Internet**. Atacante Kali + objetivo en el mismo segmento aislado.

3. **Repositorio y formato.** Carpeta del PAI-5 dentro del repo de la asignatura (seguid el patrón de los anteriores). Capturas y logs nombrados por fase desde el primer momento (`recon_01_nmap.png`, `expl_02_samba.log`, …).

4. **Las 2 vulnerabilidades que vais a explotar "en serio".** Fijadlas ya para que el Rol B sepa qué atacar. Propuesta sobre Metasploitable2 (elegid 2 como mínimo, dos son de familias distintas a propósito):
   - **vsftpd 2.3.4 backdoor** — `CVE-2011-2523` (CWE-78, CVSS 10.0) → shell root directa por puerto 6200.
   - **Samba `username map script`** — `CVE-2007-2447` (CWE-78, CVSS 6.0/alto) → ejecución remota de comandos.
   - *(reserva)* **UnrealIRCd backdoor** `CVE-2010-2075`, **distcc** `CVE-2004-2687`.
   - Para la **escalada**, la vía más limpia y reproducible: **NFS con `no_root_squash`** (montáis el export, colocáis un binario SUID propiedad de root) o **misconfiguración de `sudo`/SUID** detectada con LinPEAS. El Rol C decide cuál documenta.

> Importante para la nota: entregáis los ficheros **sin credenciales dentro** (contraseñas, claves, tokens). Si aparecen, penaliza. Revisadlo en el cierre.

---

## Visión general del reparto

| Rol | Persona (sugerida) | Fases NIST que cubre | Secciones del informe que redacta |
|-----|--------------------|----------------------|-----------------------------------|
| **Rol A** | *(a decidir)* | Planificación + Reconocimiento + Análisis de vulnerabilidades | Alcance y escenario · Metodología y herramientas · Reconocimiento |
| **Rol B** | *(a decidir)* | Explotación (≥2 vulnerabilidades) | Explotación |
| **Rol C** | *(a decidir)* | Escalada de privilegios + Post-explotación + Mitigación | Escalada y post-explotación · Plan de mitigación |
| **Compartido** | Los tres | — | Portada · Índice · Resumen ejecutivo · Conclusiones · Referencias · Anexos · montaje del `.zip` |

El reparto es equitativo: cada rol se lleva una porción equivalente de trabajo técnico y 2–3 secciones del informe. Si queréis respetar el histórico, Fran puede volver a coger el **Rol C**; es intercambiable.

---

## ROL A — Planificación, laboratorio y reconocimiento

Monta el laboratorio y deja el objetivo perfilado: qué máquina es, qué sistema operativo corre, qué servicios y versiones expone y qué vulnerabilidades conocidas tiene cada versión. Es el trabajo del que se alimentan los otros dos roles, así que termina primero.

### Tareas paso a paso

**A.1 — Montaje del laboratorio aislado**
1. Instalar el hipervisor (VirtualBox) en el equipo anfitrión.
2. Crear la VM **atacante** (Kali Linux, herramientas ya incluidas) y la VM **objetivo** (Metasploitable2).
3. Configurar una **red solo-anfitrión / privada sin salida a Internet** y comprobar conectividad únicamente entre ambas (`ping` atacante ↔ objetivo).
4. Capturar: configuración de red de ambas VMs, `ip a` en Kali, versiones de SO de las dos máquinas.
5. Anotar versiones exactas de todo (VirtualBox x.y, Kali rolling AAAA.N, Metasploitable2) → van en "Metodología y herramientas".

**A.2 — Descubrimiento de host y sistema operativo**
1. Barrido de red para localizar la IP del objetivo:
   `nmap -sn 192.168.56.0/24`
2. Detección de SO (fingerprinting activo):
   `nmap -O 192.168.56.X`
3. Fingerprinting pasivo complementario con **p0f** (`p0f -i eth0`) generando algo de tráfico hacia el objetivo. Documentar la limitación: en caja negra el pasivo puede no identificar el objetivo (`os = ???`), por eso el activo manda.
4. *(opcional)* `xprobe2 -rv 192.168.56.X` como segunda fuente activa.

**A.3 — Enumeración de servicios y versiones**
1. Escaneo de puertos con versiones:
   `nmap -sV -p- 192.168.56.X`
2. Scripts NSE de enumeración:
   `nmap -sC -sV -p<puertos_abiertos> 192.168.56.X`
3. Inspección servicio a servicio para confirmar versión por el banner: FTP (`ftp`/`nc IP 21`), SSH, HTTP (`curl -I IP`), Samba (`enum4linux` / script NSE `smb-os-discovery`), MySQL (`nc IP 3306`), etc.
4. Construir la **tabla de servicios**: puerto → servicio → versión exacta → estado.

**A.4 — Análisis de vulnerabilidades**
1. Por cada versión detectada, buscar fallos conocidos:
   - `searchsploit <servicio> <versión>`
   - Consulta en **NVD** (ficha CVE + CVSS + versiones afectadas), **CVE.org** (identificador y descripción) y **Exploit-DB** (PoC pública).
   - Comprobar en **CISA KEV** si alguno está en explotación activa (eso prioriza el hallazgo).
2. Análisis automático para no dejarse nada: **OpenVAS/Greenbone** sobre el objetivo y **Nikto** (`nikto -h IP`) contra el servicio web. Revisar los resultados a mano (falsos positivos).
3. Entregar la **matriz de vulnerabilidades candidatas**: servicio · versión · CVE · CWE · CVSS · ¿en KEV? · ¿exploit público? Esta tabla es la que usa el Rol B para decidir qué ataca.

### Evidencias que debe capturar el Rol A
Capturas/logs de: topología y config de red, `nmap -sn`, `nmap -O`, p0f, `nmap -sV -p-`, scripts NSE, banners por servicio, `searchsploit`, OpenVAS y Nikto. Guardar las salidas de consola completas (van a Anexos).

### Secciones del informe a cargo del Rol A
- **Alcance y escenario** (máquina objetivo + entorno de pruebas; modalidad caja negra; aviso legal: solo máquina propia, autorización).
- **Metodología y herramientas** (NIST SP 800-115; las tres técnicas: revisión / identificación y análisis / validación; herramientas con marca, producto y **versión**). *Esta sección se redacta a medias con los otros roles, pero A la coordina.*
- **Reconocimiento** (servicios, versiones y vulnerabilidades detectadas; incluir la tabla de A.3 y la matriz de A.4).

---

## ROL B — Explotación

Demuestra, de forma controlada y reproducible, que **al menos dos vulnerabilidades distintas** permiten acceso real a la máquina. Por cada una documenta todo lo necesario para que el profesor pueda repetirla sin preguntaros nada.

### Tareas paso a paso

**B.1 — Vulnerabilidad #1 (ejemplo: vsftpd 2.3.4 backdoor — CVE-2011-2523)**
1. Lanzar Metasploit: `msfconsole`.
2. Buscar y cargar el módulo:
   `search vsftpd` → `use exploit/unix/ftp/vsftpd_234_backdoor`
3. `show options`, fijar `set RHOSTS 192.168.56.X`.
4. `exploit` → confirmar shell (`id`, `whoami`, `hostname`).
5. Guardar un **resource script** reproducible (`vsftpd.rc`) con los `set` y el `run`.

**B.2 — Vulnerabilidad #2 (ejemplo: Samba username map script — CVE-2007-2447)**
1. En Metasploit: `use exploit/multi/samba/usermap_script`.
2. `set RHOSTS`, `set LHOST 192.168.56.<kali>`, elegir payload de shell reversa.
3. `exploit` → confirmar acceso (`id`).
4. *(valor añadido)* Reproducir **una** de las dos también de forma **manual** (sin Metasploit) para enseñar que entendéis el mecanismo: p. ej. en vsftpd, disparar el backdoor con `nc` conectándose al puerto 6200. Esto sube nota y evita depender solo del framework.

**B.3 — Documentación por vulnerabilidad (obligatorio, para cada una)**
- **Descripción** del fallo y del componente afectado.
- **Identificación:** CVE, CWE y puntuación **CVSS** (con el vector).
- **Técnica MITRE ATT&CK:** táctica + código de técnica. Para RCE por servicio de red → `T1210` (Exploitation of Remote Services); si usáis credenciales por defecto/fuerza bruta → `T1110`. Etiquetad cada acción.
- **Prueba de concepto:** capturas de la sesión abierta y de `id`/salida de comandos.
- **Pasos de reproducción:** comandos exactos, en orden, desde cero.
- **Sugerencia de mitigación** inicial (el detalle fino lo cierra el Rol C en su plan).

### Evidencias que debe capturar el Rol B
Por cada vulnerabilidad: captura del `search`/`use`, de `show options`, de la ejecución y de la sesión abierta con `id`. Los **scripts** (`.rc`) y configuraciones usadas van a Anexos (y se citan en el cuerpo).

### Sección del informe a cargo del Rol B
- **Explotación** (una subsección por vulnerabilidad con la estructura de B.3).

---

## ROL C — Escalada de privilegios, post-explotación y mitigación

Partiendo del acceso que consigue el Rol B, eleva a **root**, mide hasta dónde se llega y redacta el plan de mitigación de todo el informe. Cierra el ciclo del pentest.

### Tareas paso a paso

**C.1 — Escalada de privilegios a root**
1. Enumeración automática desde la shell inicial: subir y ejecutar **LinPEAS** (`./linpeas.sh`), revisar binarios **SUID**, `sudo -l`, cron, versión de kernel.
2. Elegir y ejecutar **una** vía reproducible. Propuesta principal en Metasploitable2 → **NFS con `no_root_squash`**:
   - Desde Kali: `showmount -e 192.168.56.X` (ver que `/` está exportado).
   - Montar: `mount -t nfs 192.168.56.X:/ /mnt/target`.
   - Colocar un binario propio **SUID root** (p. ej. una shell) en el export y ejecutarlo desde la sesión de la víctima para obtener `uid=0`.
   - Alternativa si preferís otra: explotar un **SUID mal configurado** o una **misconfiguración de `sudo`** que detecte LinPEAS.
3. **Evidencia del escalado:** captura de `id` mostrando `uid=0(root)` y `whoami` → `root`. Esta captura es obligatoria para aprobar.
4. Mapear la escalada a MITRE ATT&CK: táctica *Privilege Escalation* (p. ej. `T1548` Abuse Elevation Control Mechanism / SUID, o la técnica que corresponda a la vía usada).

**C.2 — Post-explotación (alcance del compromiso)**
1. **Datos accesibles:** listar/leer ficheros sensibles ya como root (p. ej. `/etc/shadow`), **sin volcar credenciales reales al informe** — describid que se obtuvieron, no las peguéis.
2. **Credenciales/hashes:** si extraéis hashes, enseñar el *procedimiento* con **John the Ripper** o **Hydra** contra un servicio, pero de nuevo sin dejar contraseñas en claro en los ficheros entregados.
3. **Persistencia y pivoting:** describir qué sería posible (cuenta/puerta trasera, salto a otras máquinas) aunque sea a nivel conceptual en el laboratorio.
4. Mapear estas acciones a MITRE ATT&CK (p. ej. *Credential Access* `T1003` OS Credential Dumping; *Persistence* según la técnica).

**C.3 — Plan de mitigación**
- **Una recomendación concreta por cada hallazgo** del informe (las 2 vulnerabilidades del Rol B + la vía de escalada + las debilidades de configuración que salgan en recon). Para cada una: qué corregir y cómo (actualizar/retirar la versión vulnerable, cerrar/filtrar el servicio, corregir `no_root_squash`/exports NFS, quitar SUID innecesarios, reglas de firewall, etc.).
- Priorizar por gravedad (CVSS) y urgencia (si está en **CISA KEV**).

### Evidencias que debe capturar el Rol C
LinPEAS, `showmount`/`mount` (o la vía elegida), la captura de `id → uid=0`, y las salidas de post-explotación. Todo a Anexos.

### Secciones del informe a cargo del Rol C
- **Escalada de privilegios y post-explotación** (escalada lograda + evidencias del alcance).
- **Plan de mitigación** (recomendación por hallazgo).

---

## Tareas compartidas (los tres, en la fase final)

Repartíos estas, pero son responsabilidad común:

- **Portada e índice.**
- **Resumen ejecutivo** (media página: qué se hizo y el hallazgo principal). Se escribe **al final**, cuando ya hay resultados.
- **Conclusiones.**
- **Referencias** (NIST SP 800-115, fichas NVD/CVE/Exploit-DB de cada CVE, MITRE ATT&CK, documentación de herramientas). No cuentan para el límite de páginas.
- **Anexos**: logs completos y capturas de **todas** las fases + scripts y configuraciones. No cuentan para el límite.
- **Control de calidad del entregable:**
  - Cuerpo del informe **≤ 20 páginas** (sin portada, índice, referencias ni anexos).
  - Cada acción mapeada a **MITRE ATT&CK**.
  - ≥ **2 vulnerabilidades distintas** explotadas + **acceso no autorizado** + **escalada a root**, todo **reproducible**.
  - **Sin credenciales** en ningún fichero entregado.
  - Montar `PAI5-ST20.zip` con: informe PDF + scripts/configuraciones + logs/evidencias.
  - Subir **solo por Enseñanza Virtual** (no vale correo ni mensajería interna). La entrega tardía penaliza 10 % por día.

---

## Estructura final del informe (mapa rol → sección)

| # | Sección del informe | Responsable |
|---|---------------------|-------------|
| — | Portada e índice | Compartido |
| 1 | Resumen ejecutivo | Compartido (al final) |
| 2 | Alcance y escenario | Rol A |
| 3 | Metodología y herramientas | Rol A (coordina) + aportes B y C |
| 4 | Reconocimiento | Rol A |
| 5 | Explotación | Rol B |
| 6 | Escalada de privilegios y post-explotación | Rol C |
| 7 | Plan de mitigación | Rol C |
| 8 | Conclusiones | Compartido |
| — | Referencias | Compartido |
| — | Anexos (logs, capturas, scripts) | Cada rol aporta los suyos |

---

## Orden de ejecución recomendado

1. **Todos:** decisiones del punto 0 + montaje del laboratorio (Rol A lidera).
2. **Rol A** termina recon + análisis de vulnerabilidades → entrega la matriz de vulnerabilidades.
3. **Rol B** explota las 2 vulnerabilidades con esa matriz.
4. **Rol C** parte de la shell de B → escala a root → post-explotación → plan de mitigación.
5. **Todos:** resumen ejecutivo, conclusiones, referencias, anexos, revisión ≤20 páginas y sin credenciales, montaje y subida del `.zip`.

Empezad por el laboratorio: es lo que más tiempo consume y bloquea al resto. Y tomad evidencias desde el primer comando — sin capturas no hay informe.
