# Detección de ataques en un entorno Active Directory con Wazuh

Proyecto personal de laboratorio para practicar detección de ataques (Blue
Team) sobre un entorno Active Directory ya existente, usando Wazuh como SIEM.
Continúa el laboratorio base documentado en
[laboratorio-active-directory](https://github.com/CarlosO207/laboratorio-active-directory).

## Índice

1. [Objetivo](#1-objetivo)
2. [Arquitectura del laboratorio](#2-arquitectura-del-laboratorio)
3. [Fase 1 — Despliegue de Wazuh](#3-fase-1--despliegue-de-wazuh)
4. [Fase 2 — Simulación de ataque](#4-fase-2--simulación-de-ataque)
5. [Fase 3 — Detección y análisis](#5-fase-3--detección-y-análisis)
6. [Fase 4 — Hardening](#6-fase-4--hardening)
7. [Problemas encontrados y soluciones](#7-problemas-encontrados-y-soluciones)
8. [Lecciones aprendidas](#8-lecciones-aprendidas)
9. [Próximos pasos](#9-próximos-pasos)

---

## 1. Objetivo

Montar un SIEM (Wazuh) sobre el laboratorio de Active Directory, instalar
agentes en el controlador de dominio y en un cliente, simular un ataque real
contra el laboratorio desde una máquina Kali, y analizar cómo se detecta y
qué medidas de hardening lo mitigarían. Todo el trabajo se realiza
exclusivamente contra máquinas propias, aisladas en una red interna de
VirtualBox sin salida a redes de terceros para el tráfico de ataque.

## 2. Arquitectura del laboratorio

| Máquina  | Rol                              | IP (red interna `labnet`) |
|----------|-----------------------------------|----------------------------|
| DC01     | Controlador de dominio (empresa.local) | 192.168.10.10 |
| CLIENT01 | Cliente Windows 11 unido al dominio    | 192.168.10.20 |
| WAZUH01  | Servidor Wazuh (manager + indexer + dashboard) | 192.168.10.30 |
| Kali     | Máquina atacante                       | 192.168.10.50 |

Todas las máquinas están en VirtualBox, conectadas por una red interna
(`labnet`) aislada de la red doméstica. Cada una tiene además un adaptador
NAT independiente solo para actualizaciones y descargas, sin comunicación
entre sí por esa vía.

![Red del laboratorio](capturas/01-conectividad-kali-client01.png)

## 3. Fase 1 — Despliegue de Wazuh

- VM Ubuntu Server 24.04.5 LTS (WAZUH01), 4 vCPU / 8 GB RAM / 58 GB disco.
- Instalación con el instalador oficial `wazuh-install.sh -a` (all-in-one:
  manager + indexer + dashboard), versión 4.14.
- Acceso al dashboard vía reenvío de puertos NAT (`127.0.0.1:8443` → `443`).
- Agentes instalados en DC01 y CLIENT01 apuntando a `192.168.10.30`.

**Problema real encontrado:** DC01, al ser controlador de dominio, no tenía
configurado ningún reenviador DNS, por lo que no resolvía nombres de
Internet aunque sí tenía salida a la red. Se solucionó añadiendo un
reenviador (`Add-DnsServerForwarder -IPAddress 8.8.8.8`). Esto afecta
también a CLIENT01, que usa DC01 como DNS.

![Agentes activos en el dashboard](capturas/02-agentes-activos.png)

## 4. Fase 2 — Simulación de ataque

**Ataque:** fuerza bruta contra el servicio SMB de CLIENT01, desde Kali,
usando `netexec` (sucesor de CrackMapExec) contra una cuenta local de
prueba creada específicamente para el ejercicio (`labtest`), nunca contra
cuentas reales del dominio.

```
netexec smb 192.168.10.20 -u labtest -p pass.txt --local-auth -t 1 --jitter 3
```

**Hallazgo real:** Windows 11/Server 2025 (build 26100) incluyen protección
nativa anti-fuerza-bruta en SMB que introduce retardos tras varios fallos
seguidos desde el mismo origen, lo que provocaba timeouts en el ataque
lanzado a ritmo normal. Fue necesario reducirlo a un hilo y con pausas
aleatorias (`--jitter`) para completarlo con éxito.

![Ataque de fuerza bruta SMB desde Kali](capturas/03-ataque-netexec-nmap.png)
![Fuerza bruta SMB completada con éxito](capturas/03b-ataque-netexec-exito.png)

## 5. Fase 3 — Detección y análisis

El ataque fue detectado sin configuración adicional, usando las reglas de
Wazuh por defecto sobre el canal de eventos de Seguridad de Windows.

| Evento | Regla Wazuh | Nivel | MITRE ATT&CK |
|---|---|---|---|
| Fallo de autenticación (contraseña incorrecta) | 60122 — *Logon Failure - Unknown user or bad password* | 5 | T1531 — Account Access Removal (táctica: Impact) |
| Autenticación correcta tras los fallos | 92652 — *Successful Remote Logon Detected... NTLM authentication, possible pass-the-hash attack* | 6 | T1550.002 (Pass the Hash) / T1078.002 (Domain Accounts) |

**Observación:** la regla de fallo de login (60122) no distingue un fallo
aislado de un patrón de fuerza bruta: la técnica MITRE más adecuada para la
secuencia completa de intentos sería **T1110 — Brute Force**, no T1531.
Del mismo modo, la regla de éxito marca cualquier login NTLM remoto como
"posible pass-the-hash" aunque en este caso fue una autenticación normal
con usuario y contraseña, lo que genera cierto ruido/falso positivo parcial
en la clasificación automática.

![Dashboard de Threat Hunting durante el ataque](capturas/04-threat-hunting-dashboard.png)
![Detalle del evento de login fallido](capturas/05-evento-fallo-mitre.png)
![Detalle del evento de login correcto](capturas/06-evento-exito-mitre.png)

## 6. Fase 4 — Hardening

Pendiente de completar:

- [ ] Política de bloqueo de cuenta tras N intentos fallidos en CLIENT01
      (actualmente no bloquea, lo que permitió repetir el ataque sin límite).
- [ ] Regla de correlación en Wazuh para detectar varios fallos de login
      desde el mismo origen en poco tiempo (patrón de fuerza bruta real),
      en vez de depender solo de la regla de fallo individual.
- [ ] Revisar si es necesario mantener SMB (puerto 445) abierto hacia
      CLIENT01 desde toda la red interna, o restringirlo.

## 7. Problemas encontrados y soluciones

| Problema | Causa | Solución |
|---|---|---|
| Instalador de Ubuntu solo usaba la mitad del disco | LVM por defecto no asigna todo el volumen | Extender `ubuntu-lv` manualmente en el particionado |
| DC01 sin acceso a Internet (nombres) | Sin reenviador DNS configurado | `Add-DnsServerForwarder -IPAddress 8.8.8.8` |
| Kali no veía al resto de la red interna | Adaptador de red deshabilitado / cambio de red aplicado en caliente | Apagado completo (no solo reinicio) de la VM tras cambiar la red |
| CLIENT01 no respondía a ping ni SMB | Firewall de Windows bloqueando ICMP y SMB entrantes por defecto | Habilitar reglas de "Compartir archivos e impresoras" e ICMPv4-In |
| Fuerza bruta SMB fallaba con timeout | Protección anti-fuerza-bruta nativa de Windows 11/Server 2025 | Reducir velocidad del ataque (`-t 1 --jitter`) |
| Contraseña de prueba no coincidía | PowerShell interpreta `$` como variable sin comillas simples | Usar comillas simples: `net user labtest 'Pa$$w0rd123'` |

## 8. Lecciones aprendidas

- Un SIEM bien configurado detecta ataques básicos "de fábrica", sin reglas
  personalizadas, simplemente recogiendo el canal de Seguridad de Windows.
- El mapeo automático a MITRE ATT&CK de Wazuh es útil pero no siempre
  preciso; hay que revisar manualmente si la técnica asignada encaja con
  lo que realmente ocurrió.
- Windows moderno (11/Server 2025) ya incorpora cierta resistencia a fuerza
  bruta por defecto en SMB, algo a tener en cuenta al diseñar pruebas.
- Problemas de red "tontos" (DNS, firewall, adaptador de VM) consumen tanto
  tiempo como la parte "interesante" del ejercicio, y documentarlos tiene
  tanto valor para un CV como el ataque en sí.

## 9. Próximos pasos

- Añadir una regla de correlación personalizada en Wazuh para fuerza bruta.
- Aplicar las medidas de hardening de la Fase 4 y repetir el ataque para
  comprobar que ahora se bloquea/detecta mejor.
- Documentar un segundo escenario de ataque (por ejemplo, Kerberoasting o
  enumeración de usuarios del dominio) con el mismo formato.
