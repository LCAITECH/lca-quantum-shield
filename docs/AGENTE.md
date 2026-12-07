# Agente interno (LCA Shield Internal) · versión 1

Un solo archivo (`lca-agente.pyz`, unos 50 KB) que el área de IT del cliente ejecuta **una vez** en un servidor Linux. Hace el inventario criptográfico interno y deja un informe en el mismo servidor. **No envía nada.**

> Antes de usarlo en un cliente: autorización expresa y por escrito, NDA y alcance definido. Ver [ALCANCE-Y-AUTORIZACION.md](ALCANCE-Y-AUTORIZACION.md).

## Cómo se usa

**1. Generar el archivo** (en la máquina de LCA ITECH):

```powershell
python tools/build_agente.py
```

Deja `dist/lca-agente.pyz` y `dist/lca-agente.pyz.sha256` (la huella para que el cliente verifique que el archivo no fue alterado).

**2. En el servidor del cliente** (Linux, Python 3.9 o superior):

```bash
sha256sum lca-agente.pyz          # comparar con la huella entregada
sudo python3 lca-agente.pyz       # recomendado: con sudo ve todos los archivos y procesos
```

Sin `sudo` también funciona, pero algunos archivos y los nombres de los procesos del sistema no quedan visibles; el informe lo aclara.

Si falta la librería `cryptography`: `sudo apt install python3-cryptography` (Debian/Ubuntu).

Opciones:

| Opción | Para qué |
|---|---|
| `--salida CARPETA` | Dónde guardar el informe (por defecto `lca-agente-<servidor>-<fecha>`) |
| `--sin-puertos` | Solo archivos y versiones, sin conectarse a ningún servicio |
| `--max-puertos N` | Límite de puertos a analizar (100) |
| `--certificado RUTA` | Agregar certificados que no están en las configuraciones (repetible) |

**3. Resultado:** una carpeta con permisos solo para el usuario que lo ejecutó. Si se usó `sudo`, la carpeta queda a nombre de quien ejecutó `sudo` (no de root), así puede abrir el informe sin volver a usar `sudo`; el resto de los usuarios sigue sin acceso.

| Archivo | Contenido |
|---|---|
| `informe.html` | El informe para leer o imprimir. Abre en cualquier navegador, sin internet. |
| `resultado.json` | Los mismos datos, para procesarlos o consolidar varios servidores. |
| `registro.log` | Cada archivo leído, comando ejecutado y conexión abierta, con su hora. |

El cliente revisa la carpeta y decide si la comparte, por un canal seguro.

## Varios servidores: informe consolidado

Cuando la auditoría abarca varios servidores, se juntan las carpetas que devuelve cada uno y se genera **un solo informe de la organización**. Se corre en la máquina de quien arma el informe (no en los servidores del cliente), desde una copia del proyecto:

```powershell
python -m quantum_shield.agente.consolidar CARPETA_CON_LOS_RESULTADOS --organizacion "Nombre" --salida CARPETA
```

Busca todos los `resultado.json` que haya adentro y deja `informe-consolidado.html` y `consolidado.json`:

| Sección | Contenido |
|---|---|
| **Nota de la organización** | La de su servidor más débil, con el promedio y cuántos servidores hay de cada nota |
| **Estado por servidor** | Ordenados del más débil al más preparado |
| **Plan de migración** | En tres etapas, con la cantidad de servidores afectados por cada tema |
| **Hallazgos** | Cada tema una sola vez, con todos los servidores y ubicaciones |
| **Inventario** | Cada algoritmo y en cuántos servidores aparece |
| **Certificados** | Ordenados por vencimiento; marca los que están compartidos entre servidores |
| **Avisos** | Servidores relevados sin `sudo`, nombres repetidos y archivos rechazados |

- No se conecta a nada ni envía nada.
- Los archivos vienen de otros equipos: los que no tienen la forma esperada se rechazan (y se avisa), y todo su texto se escapa en el informe.
- Dos resultados con el mismo nombre de servidor no se descartan solos: se numeran y se avisa, para que decida una persona.
- El informe consolidado concentra datos de toda la infraestructura: compartirlo solo por un canal seguro.

## Qué analiza

| Área | Qué mira |
|---|---|
| **Servicios en escucha** | Lee `/proc/net/tcp*`, detecta cuáles hablan TLS o SSH, y analiza cada uno con el mismo motor del análisis externo (versiones, cifrados, intercambio poscuántico, certificado, SSH). |
| **Software** | Versiones de OpenSSL, OpenSSH, nginx, Apache, HAProxy y OpenVPN, y paquetes criptográficos instalados. |
| **Configuraciones** | nginx, Apache, HAProxy, `sshd_config` y OpenVPN: protocolos, cifrados, grupos de intercambio y certificados, con archivo y línea. |
| **Certificados en disco** | Los que nombran las configuraciones y los de `/etc/letsencrypt/live`. |
| **Claves de host SSH** | Tipo y tamaño, leyendo solo los archivos `.pub`. |
| **WireGuard** | Detecta las interfaces, sin abrir su configuración (contiene la clave privada). |

La **nota del servidor** es la de su servicio más débil: una cadena es tan fuerte como su eslabón más débil. El informe muestra además el promedio y la nota de cada servicio.

## Garantías (se cumplen por diseño y están probadas)

- **Solo lectura.** No modifica archivos, servicios ni configuraciones.
- **No envía nada.** Solo se conecta a servicios del mismo servidor.
- **No escucha conexiones** ni ejecuta comandos remotos.
- **No analiza claves privadas.** Las rutas de claves (`/private/`, `privkey`, `*.key`, `ssh_host_*_key`, `/etc/wireguard/`, almacenes Java, `/etc/shadow`) no se abren. Si un archivo combina certificado y clave (HAProxy) o trae secretos embebidos (OpenVPN), los secretos se descartan apenas se lee el archivo, sin analizarlos ni guardarlos.
- **Comandos fijos y de solo consulta** (`openssl version`, `ssh -V`, `dpkg-query`…), sin shell.
- **Registro completo** de todo lo que hizo, en `registro.log`.
- La carpeta de salida y sus archivos se crean con permisos solo para el usuario (0700 y 0600).

Todo esto está cubierto por pruebas automáticas en `tests/test_agente.py`.

## Lo que todavía no cubre (versión 1)

- Contenedores por dentro (sí sus puertos publicados).
- Servicios con STARTTLS (SMTP, IMAP, PostgreSQL): se listan, no se analizan.
- Bases de datos, aplicaciones Java o .NET y sus almacenes de claves, firmas de código, backups.
- Windows.

## Validación

Probado en la VM del laboratorio (Ubuntu 24.04, sin `sudo`), con los tres servidores del laboratorio Docker levantados. Encontró los 26 puertos en escucha y analizó los 8 con TLS o SSH. Las notas coincidieron con lo esperado para cada escenario: viejo **E/E**, actual **C/D**, poscuántico **A/A** (TLS/SSH). Además detectó OpenSSL 3.0.13 sin ML-KEM y OpenSSH 9.6 con NTRU Prime.
