# Registro de cambios

Todos los cambios importantes de LCA Quantum Shield. El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y las versiones, [versionado semántico](https://semver.org/lang/es/).

Hay dos componentes con versión propia: la **aplicación** (análisis externo, sitio y API) y el **agente interno**.

## [Sin publicar]

### Agregado

- **Revisión de un certificado a mano** (página `/certificado/`, con acceso desde el menú, la portada y el informe), para portales de Wi-Fi, intranets y equipos sin dirección pública: se pega o se sube el certificado y se informa si está vencido, para qué nombres vale, quién lo emitió y qué algoritmos usa. No se conecta a ningún lado ni guarda nada, y el navegador envía solo los bloques de certificado.
- **Informe consolidado de la organización:** junta los `resultado.json` de varios servidores en un solo informe, con la nota del servidor más débil, plan, hallazgos por servidor, inventario y certificados compartidos (`python -m quantum_shield.agente.consolidar`).

### Cambiado

- Cuando un nombre no está publicado en internet (por ejemplo, el portal de un Wi-Fi), el sitio lo explica en lugar de decir que no existe, y ofrece analizar el dominio principal (con el mismo aviso de autorización).
- El sitio pide aceptar los términos y confirmar la autorización sobre el dominio antes de cada análisis; se quitaron los dominios de ejemplo de la portada.

### Corregido

- El informe PDF salía sin las explicaciones de los hallazgos (solo título y un recuadro vacío) y dejaba páginas casi en blanco.
- Si no se podía comprobar el intercambio de claves poscuántico, el resultado podía ser 100/100, nota A y «ya negocia criptografía poscuántica». Ahora el máximo es 69 y se informa que quedó sin comprobar.
- Un certificado firmado con SHA-1 figuraba en el inventario como «Resistente» y no generaba hallazgo.
- Un certificado DSA de menos de 2048 bits no generaba hallazgo crítico.
- Documentación que todavía daba el análisis sin límite de uso y la auditoría interna sin desarrollar.
- Con certificados duales (ECDSA y RSA) el inventario mostraba solo uno. Ahora se muestran los dos, y el segundo genera un hallazgo si es débil, está vencido o por vencer, o firmado con SHA-1 o MD5.
- El borrador Kyber figuraba con prioridad «Destino»; ahora aparece como «Borrador retirado» y «Reemplazar».
- En el informe del sitio público, SSH aparecía con tilde dentro de «Lo que analizamos» aunque no se analiza.
- Un dominio que apunta a una dirección interna mostraba al público un mensaje pensado para programadores.

## [0.1.0] - 2026-12-06 · Primera versión pública

Aplicación 0.1.0 · Agente interno 1.0.0

### Agregado

**Análisis externo de dominios**
- Sonda TLS 1.3 propia que detecta intercambio de claves poscuántico (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM puro y el borrador Kyber), sin depender de que el OpenSSL local soporte ML-KEM.
- Sonda TLS 1.2 propia para cifrados rotos (3DES, RC4, NULL), que funciona aunque el OpenSSL local ya no los incluya.
- Revisión de versiones de TLS, secreto perfecto hacia adelante, certificado y cadena de confianza, y algoritmos de SSH.
- *Quantum Readiness Score* de 0 a 100 con metodología pública: seis categorías con pesos según la urgencia de cada familia de algoritmos.
- Inventario criptográfico detectado: cada algoritmo con su función, dónde se vio y su familia de riesgo (roto hoy, vulnerable a Shor, resistente, poscuántico).
- Hallazgos con explicación en palabras simples, por qué importan y qué recomendamos evaluar, más configuraciones de referencia para nginx, Apache, HAProxy y OpenSSH.
- Plan de migración en tres etapas y reloj con los hitos del NIST.
- Informe en pestañas (Resumen, Inventario, Hallazgos, Plan, Detalle técnico) e informe imprimible en PDF.
- Uso desde la terminal: `python -m quantum_shield.cli dominio`.

**Sitio**
- Una página por sección: Analizar, ¿Por qué ahora?, Explicado simple, Casos, Metodología, y Privacidad y términos.
- «¿Por qué ahora?»: el NIST IR 8547 (versión final, octubre de 2026) en español, con la línea de tiempo oficial, a quién aplica cada fecha, lo que esas fechas no significan y enlaces a las fuentes.
- «Explicado simple»: glosario con analogías y preguntas frecuentes para personas sin formación técnica.
- «Casos»: tres servidores de laboratorio (notas E, C y A) explicados.
- Avisos en cada informe: los resultados son orientativos, requieren validación técnica y legal, y ninguna acción se aplica automáticamente.
- SEO: título y descripción por página, dirección canónica, datos estructurados, imagen para compartir en redes, `sitemap.xml`, `robots.txt` y página 404.
- Publicación automática en GitHub Pages; el sitio funciona aunque la API no esté disponible.

**Agente interno (1.0.0)**
- Un solo archivo (`lca-agente.pyz`) para servidores Linux: servicios en escucha, versiones de OpenSSL y OpenSSH, configuraciones de nginx, Apache, HAProxy, SSH y OpenVPN (con archivo y línea), certificados en disco, claves públicas de SSH y WireGuard.
- Informe HTML autocontenido, resultado en JSON y registro de cada archivo leído, comando ejecutado y conexión abierta.
- La nota del servidor es la de su servicio más débil.

**Laboratorio y pruebas**
- Laboratorio Docker con tres servidores reales (viejo, actual y poscuántico) y sus resultados esperados (`lab/`).
- Laboratorio simulado en Python que corre junto con el resto de las pruebas.
- 148 pruebas automáticas, también en GitHub Actions (Python 3.11 y 3.12).

**Documentación**
- Alcance y autorización, guía de algoritmos, respaldo del NIST, guía del agente, despliegue, laboratorio y política de seguridad.

### Seguridad

- **Versión pública de la API:** solo dominios (no direcciones IP), solo puerto 443, sin sonda SSH hacia terceros, bloqueo de redes privadas, límite de análisis por persona, máximo de análisis simultáneos y caché por dominio.
- Sin registros de qué dominios se analizan, sin cookies ni analítica.
- Cabeceras de seguridad (CSP estricta, HSTS, protección contra marcos) y CORS solo para el sitio oficial.
- Contenedor sin privilegios, con sistema de archivos de solo lectura y límites de memoria y CPU.
- Un enlace con un dominio precargado no inicia el análisis sin una acción del usuario.
- **Agente:** solo lectura; nunca abre archivos de claves privadas ni de contraseñas; si un archivo trae secretos embebidos, se descartan al leerlo; no escucha conexiones ni envía nada; todo el contenido de los servidores se escapa en el informe.
- Reporte privado de vulnerabilidades habilitado (ver `SECURITY.md`).

### Corregido durante la validación

- Los servidores que solo ofrecen suites con SHA-1 aparecían «sin TLS 1.2» y sin certificado, y se perdía el hallazgo crítico de transporte RSA: un servidor viejo salía mejor de lo que estaba.
- 3DES y RC4 no se detectaban cuando el OpenSSL local no los incluía.
- Un servicio que escucha en todas las interfaces (`0.0.0.0`) se marcaba como no expuesto en el agente.
- Compatibilidad con `cryptography` anterior a la versión 42 y con Python 3.9 a 3.11 en el agente.
- Un certificado que no se puede validar por falta de nombre de host ya no se informa como «no confiable».

[Sin publicar]: https://github.com/LCAITECH/lca-quantum-shield/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/LCAITECH/lca-quantum-shield/releases/tag/v0.1.0
