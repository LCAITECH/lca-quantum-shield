# Seguridad

LCA Quantum Shield es una herramienta de seguridad: tomamos en serio cualquier problema que la afecte.

## Cómo reportar una vulnerabilidad

**No abras un issue público.** Usá el reporte privado de GitHub:

1. Pestaña **Security** de este repositorio.
2. **Report a vulnerability**.

Incluí qué encontraste, cómo reproducirlo y qué impacto tiene. Respondemos lo antes posible y te avisamos cuando esté corregido.

## Qué nos interesa especialmente

- Formas de usar el análisis externo público para atacar o recorrer sistemas de terceros (saltear el límite de uso, la restricción a dominios o al puerto 443, el bloqueo de redes privadas).
- Formas de que el agente interno lea, guarde o transmita claves privadas, contraseñas o datos que no debería.
- Formas de que la revisión de certificados a mano envíe, procese o conserve una clave privada.
- Inyección de contenido en los informes (HTML o JavaScript provenientes de los servidores analizados).
- Resultados incorrectos que hagan ver más seguro de lo que está a un servidor vulnerable.

## Fuera de alcance

- Ataques de denegación de servicio contra el sitio público.
- Escanear con esta herramienta sistemas que no son tuyos o para los que no tenés autorización.
