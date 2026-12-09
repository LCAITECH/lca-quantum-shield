# Despliegue público

## Arquitectura

```
quantum.lcaitech.com        → GitHub Pages: el sitio (portada, educación, NIST, privacidad, metodología)
        │  el navegador llama a la API solo para analizar un dominio
        ▼
quantum-api.lcaitech.com    → Cloudflare ──túnel──> cloudflared-quantum ──> 127.0.0.1:8770 (contenedor)
```

- **El sitio** se publica solo desde GitHub Actions (`.github/workflows/pages.yml`) con cada cambio en `main`. No depende del servidor: si la API se cae, el sitio sigue en línea y el botón "Analizar" avisa que el servicio no está disponible.
- **La API** corre en un contenedor que escucha **solo en 127.0.0.1:8770**: desde la red local o desde internet no se llega directo. El único acceso es el túnel de Cloudflare. Acepta llamadas del navegador solo desde `https://quantum.lcaitech.com` (CORS).
- Se usa `quantum-api.lcaitech.com` y no `api.quantum.lcaitech.com` porque el certificado gratuito de Cloudflare cubre un solo nivel de subdominio (`*.lcaitech.com`).
- Túnel propio (`lca-quantum`), separado de los túneles de otros proyectos.

## Sitio (GitHub Pages)

1. Repositorio → Settings → Pages → Source: **GitHub Actions**.
2. Custom domain: `quantum.lcaitech.com`.
3. En Cloudflare (DNS de lcaitech.com): registro `CNAME quantum → <usuario-de-github>.github.io`, **sin proxy (nube gris)**, y dejarlo así. GitHub emite y renueva solo su certificado (Let's Encrypt) y su red ya entrega TLS 1.3 con intercambio híbrido poscuántico: el sitio saca **A (89/100)** en nuestra propia herramienta. Con la nube naranja, GitHub no podría renovar el certificado y el sitio daría error a los tres meses.
4. Cuando Pages muestre el certificado, activar **Enforce HTTPS**.

> Si el certificado no aparece después de cargar el DNS (por ejemplo, porque GitHub consultó el dominio antes de que existiera y guardó la respuesta negativa), quitar el dominio en Settings → Pages y volver a ponerlo: eso lo obliga a pedir el certificado de nuevo.
5. Opcional, en Settings → Secrets and variables → Actions → **Variables**: `LCA_API_URL`, `LCA_SITE_DOMAIN`, `LCA_CONTACT`.

Para generarlo a mano: `python tools/build_pages.py` (deja todo en `site/`).

### Buscadores (Google Search Console)

1. En Search Console, agregar una propiedad de tipo **Dominio** (`lcaitech.com` o `quantum.lcaitech.com`).
2. Verificarla con el registro **TXT** que indica Google, cargado en el DNS de Cloudflare.
3. En **Sitemaps**, enviar `https://quantum.lcaitech.com/sitemap.xml`.

Cada sección tiene su propia dirección (`/certificado/`, `/por-que/`, `/explicado-simple/`, `/casos/`, `/metodologia/`, `/privacidad/`), con título, descripción, dirección canónica y datos estructurados propios. Los enlaces viejos con `#/seccion` redirigen solos a la dirección nueva.

## Protecciones de la versión pública (`LCA_PUBLIC=1`)

| Protección | Detalle |
|---|---|
| Solo dominios | No acepta direcciones IP. |
| Solo puerto 443 | No se puede usar para recorrer puertos. |
| Sin sonda SSH | No se conecta al puerto 22 de terceros; SSH queda para la auditoría interna. |
| Sin redes privadas | Rechaza dominios que resuelven a direcciones internas. |
| Límite de uso | 8 análisis cada 10 minutos por IP (`LCA_RATE_LIMIT`). |
| Concurrencia | Hasta 4 análisis simultáneos (`LCA_MAX_CONCURRENT`). |
| Caché | Un mismo dominio se reutiliza durante 10 minutos: no se vuelve a conectar ni consume el límite. |
| Privacidad | Sin registro de accesos (`--no-access-log`), sin cookies, sin analítica; todo en memoria. |
| Cabeceras | CSP estricta, HSTS, `X-Frame-Options: DENY`, `nosniff`. |
| Contenedor | Usuario sin privilegios, sistema de archivos de solo lectura, sin capacidades, 512 MB y 1 CPU. |
| API | Sin `/docs` ni `/openapi.json`. |
| Revisión de certificados | `POST /api/certificate`: hasta 64 KB y 20 revisiones cada 10 minutos por IP. No abre conexiones; con una clave privada no procesa nada. |

## API (contenedor)

En la VM, carpeta `~/lca-quantum/deploy`:

```bash
docker compose up -d --build     # levantar o actualizar
docker compose ps                # estado
docker compose logs --tail 50    # errores (no hay registro de visitas)
docker compose down              # apagar la API (el sitio sigue en línea)
```

Para cambiar el contacto de la política de privacidad: `LCA_CONTACT=correo@dominio docker compose up -d`.

### Actualizar a una versión nueva

1. En la máquina de desarrollo: `python -m pytest` (todo en verde).
2. Copiar a `~/lca-quantum/` en la VM exactamente lo que está en el repositorio:

   ```bash
   git archive HEAD Dockerfile .dockerignore requirements.txt quantum_shield deploy | ssh USUARIO@VM 'tar -x -C lca-quantum'
   ```

3. En la VM, guardar la imagen que está funcionando y reconstruir:

   ```bash
   docker tag lca-quantum-shield:latest lca-quantum-shield:anterior
   cd ~/lca-quantum/deploy && docker compose up -d --build
   ```

4. Comprobar `https://quantum-api.lcaitech.com/api/health` y analizar un dominio propio. La API **no se actualiza sola** con un push: sin estos pasos, el sitio y la API quedan en versiones distintas.

Para volver atrás: `docker tag lca-quantum-shield:anterior lca-quantum-shield:latest && docker compose up -d --no-build`.

## Túnel de Cloudflare

Se crea una sola vez, con la credencial de `cloudflared` de la VM (`~/.cloudflared/cert.pem`):

```bash
cloudflared tunnel create lca-quantum
```

El registro DNS se crea **en el panel de Cloudflare**, zona lcaitech.com: `CNAME quantum-api → <ID del túnel>.cfargotunnel.com`, con proxy (nube naranja).

> **Cuidado con `cloudflared tunnel route dns`:** la credencial `cert.pem` pertenece a **una sola zona** (la que se eligió al hacer `cloudflared login`). Si el nombre pedido es de otra zona, `cloudflared` no da error: le agrega la zona de la credencial al final y crea un registro equivocado (por ejemplo `quantum-api.lcaitech.com.otra-zona.com`). Usarlo solo si la credencial es de lcaitech.com; si no, crear el registro en el panel.

Configuración en `~/.cloudflared/config-quantum.yml`:

```yaml
tunnel: <ID del túnel>
credentials-file: /home/<usuario>/.cloudflared/<ID del túnel>.json
ingress:
  - hostname: quantum-api.lcaitech.com
    service: http://localhost:8770
  - service: http_status:404
```

Y el conector, como contenedor con red del host (igual que los otros túneles):

```bash
docker run -d --name cloudflared-quantum --network host --restart unless-stopped \
  -v /home/<usuario>/.cloudflared:/home/<usuario>/.cloudflared:ro --user "$(id -u):$(id -g)" \
  cloudflare/cloudflared:latest tunnel --no-autoupdate --config /home/<usuario>/.cloudflared/config-quantum.yml run
```

## Recomendado en el panel de Cloudflare (lcaitech.com)

- **SSL/TLS → Edge Certificates → Minimum TLS Version: 1.2.** Por defecto Cloudflare acepta TLS 1.0 y 1.1; subirlo hace que nuestro propio sitio saque mejor nota en nuestra propia herramienta.
