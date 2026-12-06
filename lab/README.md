# Laboratorio de LCA Quantum Shield

Tres servidores con configuraciones **conocidas**, para comprobar que el escáner detecta lo que tiene que detectar, y enterarse en el momento si un cambio rompe algo.

| Escenario | Base | TLS | SSH | Resultado esperado |
|---|---|---|---|---|
| **viejo** | Debian 12 | TLS 1.0–1.2 sin 1.3, RSA-1024 con SHA-1, transporte RSA preferido | SHA-1 en intercambio y firma, 3DES | Nota **E**, varios críticos |
| **actual** | Debian 12 | TLS 1.2–1.3, ECDSA P-256 de 90 días, solo ECDHE | Moderno, sin poscuántico | Nota **C** (≈52) |
| **poscuantico** | Debian 13 | Lo mismo + **X25519MLKEM768** (OpenSSL 3.5) | OpenSSH 10: **mlkem768x25519-sha256** | Nota **A** (≈97) |

Lo que se espera exactamente de cada uno (nota, versiones, hallazgos, inventario) está en [esperado.json](esperado.json).

> **El escenario «viejo» es inseguro a propósito.** No lo expongas a internet. Ningún escenario permite iniciar sesión por SSH: no hay contraseñas ni claves autorizadas.

## 1. Levantarlo en la VM

Necesitás Docker con el plugin `compose`. Copiá la carpeta `lab/` a la VM y, dentro de ella:

```bash
docker compose up -d --build
docker compose ps        # los tres tienen que figurar "running"
```

Puertos que abre:

| Escenario | TLS | SSH |
|---|---|---|
| viejo | 8441 | 2221 |
| actual | 8442 | 2222 |
| poscuantico | 8443 | 2223 |

Para abrirlos solo en una interfaz de la VM: `LAB_BIND=192.168.1.50 docker compose up -d --build`.

## 2. Correr las verificaciones

Desde cualquier máquina con el proyecto (por ejemplo, tu Windows), con la IP de la VM:

```powershell
python lab/run_lab.py --host 192.168.1.50
```

Muestra cada verificación con ✓ o ✗ y termina con `TODO COINCIDE` o con la cantidad de fallas. Opciones:

- `--solo viejo` para un solo escenario.
- `--guardar` para guardar el resultado completo de cada escenario en `lab/resultados/` (sirve como informe de ejemplo).

También se puede correr como parte de las pruebas:

```powershell
$env:LCA_LAB_HOST = "192.168.1.50"; python -m pytest tests/test_lab_docker.py -v
```

## 3. Si algo no coincide

Puede haber tres causas, y hay que distinguirlas antes de tocar nada:

1. **El escáner se equivoca:** se corrige el motor y se agrega una prueba que lo cubra.
2. **El servidor no quedó como se pensaba** (por ejemplo, una versión de paquete distinta): se revisa con `docker compose logs <escenario>` y se ajusta la configuración.
3. **La expectativa está mal:** se corrige `esperado.json` y se deja anotado por qué.

## Laboratorio simulado (sin Docker)

Además de este laboratorio real, `tests/test_lab_simulado.py` levanta servidores simulados en Python dentro de la misma máquina, y corre con el resto de las pruebas:

```powershell
python -m pytest
```

Cubre los escenarios «viejo» y «actual» con servidores TLS reales de Python, un SSH simulado, y respondedores que simulan ML-KEM y 3DES (el OpenSSL de Python en Windows no trae ninguno de los dos). El laboratorio Docker sigue siendo necesario para validar contra **nginx y OpenSSH reales**, en especial el escenario poscuántico.

## Lo que ya encontró

Al armar el laboratorio simulado aparecieron dos fallas del escáner que hacían que **un servidor viejo saliera mejor de lo que está**. Ya están corregidas:

- **Versiones y certificado:** las sondas usaban los cifrados por defecto de Python, que excluyen las suites con SHA-1. Un servidor que solo ofrecía esas suites aparecía «sin TLS 1.2», sin certificado y sin el hallazgo crítico de transporte RSA. Ahora las sondas ofrecen todos los cifrados posibles, y el certificado se lee aunque el servidor solo hable suites débiles.
- **Expectativa corregida (no era falla del escáner):** el OpenSSL de Debian 12 no trae 3DES para TLS, así que el servidor «viejo» no puede ofrecerlo aunque nginx lo pida. El escáner lo informó bien. Ahora el laboratorio verifica que **no** lo reporte. Conclusión útil para los informes: las distribuciones actuales ya vienen sin 3DES; en la práctica aparece en equipos viejos (firewalls, impresoras, appliances).
- **3DES y RC4 invisibles:** el OpenSSL de Python en Windows no incluye esos cifrados, así que el escáner no podía pedirlos y nunca los detectaba. Ahora se prueban con un saludo TLS 1.2 armado a mano (`quantum_shield/scanner/legacy_probe.py`), sin depender del OpenSSL local.
