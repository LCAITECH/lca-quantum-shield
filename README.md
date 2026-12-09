# LCA Quantum Shield

[![Pruebas](https://github.com/LCAITECH/lca-quantum-shield/actions/workflows/pruebas.yml/badge.svg)](https://github.com/LCAITECH/lca-quantum-shield/actions/workflows/pruebas.yml)
[![Licencia: AGPL-3.0](https://img.shields.io/badge/licencia-AGPL--3.0-blue)](LICENSE)

**Probalo en [quantum.lcaitech.com](https://quantum.lcaitech.com)**

Diagnóstico de preparación para la **criptografía poscuántica**. Se ingresa un dominio y, en segundos, se obtiene un *Quantum Readiness Score* (0–100) de la **superficie externa**, el inventario de algoritmos clasificado por riesgo, los hallazgos explicados en español (también en palabras simples, para quien no es técnico), configuraciones de referencia y un plan de migración. Todo exportable como informe PDF.

Para lo que no está publicado en internet (el portal de un Wi-Fi, una intranet, un equipo) hay una [revisión del certificado a mano](https://quantum.lcaitech.com/certificado/), sin conectarse a esa red.

Incluye además un **agente interno** de un solo archivo para auditar servidores Linux por dentro, con autorización del dueño.

> *Protegé hoy la información que necesitás mantener segura mañana.*

El código es abierto a propósito: en una herramienta de seguridad, la metodología y lo que hace el agente tienen que poder auditarse.

## Alcance: qué mide y qué no

El análisis web es **LCA Shield External**: mira solo lo que una empresa expone a internet. Lo de adentro lo cubre el [agente interno](#agente-interno), con autorización escrita.

- **Ve:** el certificado del sitio, las versiones de TLS y sus suites de cifrado y el soporte de intercambio de claves poscuántico o híbrido. El servicio público se limita a dominios y HTTPS (443); no analiza SSH. Las sondas SSH quedan para análisis autorizados fuera del modo público.
- **No ve:** bases de datos, servidores internos, cifrado de backups y discos, VPN, comunicaciones entre sistemas, aplicaciones, librerías ni proveedores.

Es como inspeccionar un edificio desde la calle: se evalúan puertas y ventanas, no las cajas fuertes. **Un 94/100 significa que los servicios externos analizados obtuvieron ese puntaje, no que la organización esté preparada en un 94 %.** La interfaz y el informe PDF lo aclaran en cada resultado.

Analizar la infraestructura interna requiere **autorización expresa y por escrito del cliente** (ver [docs/ALCANCE-Y-AUTORIZACION.md](docs/ALCANCE-Y-AUTORIZACION.md)).

> El puntaje es un indicador propio de LCA ITECH basado en publicaciones públicas del NIST. **No es una certificación oficial ni está certificado por el NIST.** Que un algoritmo sea vulnerable a la computación cuántica no significa que pueda romperse hoy.

## El informe es orientativo

LCA Quantum Shield **informa y recomienda, pero no ejecuta ningún cambio.** Cada informe lo aclara al principio, al final y junto a cada configuración sugerida:

- Los resultados requieren **validación técnica y legal** por parte del cliente.
- **Ninguna acción se implementa automáticamente** ni sin aprobación expresa.
- Antes de aplicar una configuración hay que verificar si pertenece al servidor propio o a un proveedor (CDN, nube), y que no afecte a clientes antiguos.
- La última palabra es del cliente: aplicar, descartar o postergar.

## Secciones del sitio

Cada sección es una página propia, con su dirección, título y descripción para buscadores:

| Sección | Dirección | Para qué |
|---|---|---|
| **Analizar** | `/` | El análisis y el informe, organizado en pestañas: Resumen, Inventario, Hallazgos, Plan de migración y Detalle técnico. El PDF incluye todas. |
| **Certificado** | `/certificado/` | Revisión a mano del certificado de un portal Wi-Fi, una intranet o un equipo sin dirección pública, sin conectarse a esa red. |
| **¿Por qué ahora?** | `/por-que/` | El riesgo explicado con el ejemplo de una clínica, a quién le importa más, la línea de tiempo oficial del NIST IR 8547 (final, octubre de 2026), lo que esas fechas **no** significan y enlaces a las fuentes oficiales. |
| **Explicado simple** | `/explicado-simple/` | Glosario con analogías (candado, buzón, documento de identidad) y preguntas frecuentes, para quien no es técnico. |
| **Casos** | `/casos/` | Los tres servidores del laboratorio (notas E, C y A): qué tiene cada uno, qué encontró el análisis y qué cambia de uno a otro. |
| **Metodología** | `/metodologia/` | Cómo funciona el análisis y cómo se calcula el puntaje. |
| **Privacidad** | `/privacidad/` | Política de privacidad y términos de uso. |

Al publicar, `tools/build_pages.py` genera una página por sección (con el contenido ya visible en el HTML, dirección canónica, vista previa para redes y datos estructurados), `sitemap.xml`, `robots.txt` y una página 404. La imagen para compartir se regenera con `python tools/make_og.py`.

Además, cada hallazgo del informe trae una explicación **en palabras simples** antes del detalle técnico.

## Documentación

| Documento | Contenido |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | Registro de cambios por versión |
| [docs/ALCANCE-Y-AUTORIZACION.md](docs/ALCANCE-Y-AUTORIZACION.md) | Qué cubre cada tipo de análisis, cuándo hace falta autorización y la lista de control para auditorías internas |
| [docs/ALGORITMOS.md](docs/ALGORITMOS.md) | Guía rápida de las familias de algoritmos y su riesgo frente a la computación cuántica |
| [docs/AGENTE.md](docs/AGENTE.md) | Agente interno: cómo se usa, qué analiza, garantías de seguridad y limitaciones |
| [docs/RESPALDO-NIST.md](docs/RESPALDO-NIST.md) | Datos verificados del NIST IR 8547 final: calendario, a quién aplica cada fecha, fuentes y cómo comunicarlo sin exagerar |

## Arrancar

```powershell
pip install -r requirements.txt
.\run.ps1
```

Abrir <http://localhost:8765>. Para analizar IP privadas, solo con autorización del cliente: `.\run.ps1 -Internal`.

Desde la terminal:

```powershell
python -m quantum_shield.cli ejemplo.com          # resumen
python -m quantum_shield.cli ejemplo.com --json   # resultado completo
```

## Agente interno

Para la auditoría interna hay un agente de un solo archivo que el cliente ejecuta en su servidor Linux. Solo lee, no envía nada y deja un informe local:

```powershell
python tools/build_agente.py      # genera dist/lca-agente.pyz
```

```bash
sudo python3 lca-agente.pyz       # en el servidor del cliente
```

Con varios servidores, sus resultados se juntan en un informe de la organización:

```powershell
python -m quantum_shield.agente.consolidar CARPETA_CON_LOS_RESULTADOS --organizacion "Nombre"
```

Detalle, garantías y limitaciones en [docs/AGENTE.md](docs/AGENTE.md).

## Pruebas y laboratorio

```powershell
pip install -r requirements-dev.txt
python -m pytest
```

Corre las pruebas del puntaje, del clasificador, de las sondas y un **laboratorio simulado** con servidores locales. Dos pruebas de la interfaz necesitan Node; sin Node se saltean. Hay además un **laboratorio Docker** con tres servidores reales (viejo, actual y poscuántico) para levantar en una VM: ver [lab/README.md](lab/README.md).

## Qué analiza

| Sonda | Cómo | Archivo |
|---|---|---|
| Intercambio de claves poscuántico | ClientHello TLS 1.3 armado a mano que ofrece cada grupo por separado (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM puro, borrador Kyber) con `key_share` vacío. Si el servidor lo soporta, responde con un HelloRetryRequest. No requiere OpenSSL 3.5. | `quantum_shield/scanner/pq_probe.py` |
| Protocolos y cifrados | TLS 1.0 a 1.3 y transporte de clave RSA (sin secreto perfecto hacia adelante) | `quantum_shield/scanner/tls_probe.py` |
| Cifrados rotos | 3DES, RC4 y NULL con un ClientHello TLS 1.2 armado a mano, porque muchas compilaciones de OpenSSL ya no los traen | `quantum_shield/scanner/legacy_probe.py` |
| Certificado | Tipo y tamaño de clave, firma, vigencia, validación de la cadena; si hay un segundo certificado (ECDSA y RSA), también se inventaría | `quantum_shield/scanner/tls_probe.py` |
| SSH | Lee el KEXINIT del servidor, sin autenticarse: `mlkem768x25519-sha256`, `sntrup761x25519` y algoritmos obsoletos | `quantum_shield/scanner/ssh_probe.py` |

Con lo que encuentran las sondas se arma el **inventario criptográfico detectado** (`quantum_shield/inventory.py`): cada algoritmo visto desde afuera, con su función (intercambio de claves, firma, cifrado, hash), dónde se detectó (TLS 1.3, TLS 1.2, certificado, SSH) y su familia de riesgo: roto hoy, vulnerable a Shor, resistente o poscuántico. Así, RSA-2048, AES-256 y SHA-256 no aparecen como igual de urgentes.

El análisis es **pasivo**: equivale a los primeros mensajes que envía cualquier navegador o cliente SSH. No intenta autenticarse, no explota vulnerabilidades y no modifica nada.

## Metodología del puntaje

| Categoría | Puntos |
|---|---|
| Intercambio de claves poscuántico | 35 |
| Certificado y agilidad | 20 |
| Protocolos | 15 |
| SSH | 15 (no aplica si el puerto 22 no está expuesto) |
| Secreto perfecto hacia adelante | 10 |
| Cifrado simétrico | 5 |

Las categorías que no aplican se excluyen y el total se normaliza. Un hallazgo crítico limita el puntaje a 49 y, si no se puede comprobar el intercambio de claves poscuántico, el máximo es 69. Escala: A ≥ 85, B ≥ 70, C ≥ 50, D ≥ 30, E < 30. Un segundo certificado no cambia los puntos, pero genera hallazgos si tiene problemas. Detalle en `quantum_shield/scoring.py`.

Los pesos reflejan la urgencia de cada familia de algoritmos: RSA y ECC (clave pública) pesan mucho más que AES o SHA-256, que la computación cuántica debilita mucho menos. Ver [docs/ALGORITMOS.md](docs/ALGORITMOS.md).

## API

- `GET /api/scan?target=ejemplo.com`: resultado completo en JSON (`score`, `findings`, `plan`, `inventory`, `details`)
- `GET /api/scan/stream?target=ejemplo.com`: el mismo resultado con progreso en vivo (Server-Sent Events)
- `GET /api/methodology`, `GET /api/health`
- `POST /api/certificate`: revisa un certificado en PEM enviado como texto (hasta 64 KB). No abre conexiones ni guarda nada, y rechaza cualquier texto con una clave privada

## Despliegue

El sitio público se publica en GitHub Pages y la API corre aparte, detrás de Cloudflare: ver [deploy/README.md](deploy/README.md).

## Límites conocidos

- El servicio público analiza un dominio por vez en el puerto 443; no recorre subdominios ni registros MX y no analiza SSH. El agente interno es independiente y requiere autorización expresa por escrito.
- El modo público incluye límites configurables: 8 análisis no cacheados por IP cada 600 segundos, hasta 4 simultáneos y caché de 600 segundos por defecto. Rechaza destinos no permitidos y no necesita cuentas de usuario. Ver [deploy/README.md](deploy/README.md).
- La interfaz exige aceptar los términos y confirmar la autorización del dominio antes de cada análisis. Esta confirmación es un control del frontend: no es autenticación de la API ni prueba independiente de titularidad o consentimiento del tercero.
- Del análisis externo, lo que todavía no se mira: usa solo la primera dirección IP que resuelve, no prueba SSLv2 ni SSLv3, no mide el tamaño de los grupos DHE y del certificado analiza solo el del servidor, no la cadena.
- Con certificados duales (ECDSA y RSA), en un servidor que solo admite TLS 1.3 se ve uno solo.
- La revisión de un certificado a mano no comprueba la cadena de confianza ni qué equipo lo tiene instalado.
- El agente interno (v1) es solo para Linux. Ver [lo que todavía no cubre](docs/AGENTE.md#lo-que-todavía-no-cubre-versión-1).
- La metodología y los diagnósticos deben validarse con especialistas en seguridad antes de comercializar el servicio.

## Seguridad

Para reportar una vulnerabilidad, ver [SECURITY.md](SECURITY.md). No abras un issue público.

## Licencia

Copyright (C) 2026 LCA ITECH.

Distribuido bajo la [GNU Affero General Public License v3.0](LICENSE): podés usar, estudiar, modificar y compartir este software. Si lo ofrecés como servicio a otras personas (por ejemplo, en un sitio web), tenés que publicar el código fuente de tu versión bajo la misma licencia.

El Quantum Readiness Score es un indicador propio de LCA ITECH. No es una certificación oficial ni implica certificación del NIST.
