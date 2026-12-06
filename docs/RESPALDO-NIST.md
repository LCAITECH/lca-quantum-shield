# Respaldo oficial: NIST IR 8547

Datos verificados en el documento original del NIST (PDF descargado de `nvlpubs.nist.gov`, 34 páginas) y en sus páginas oficiales. Esta es la base de la sección **«¿Por qué debemos prepararnos ahora?»** del sitio y de las fechas que aparecen en los informes.

## El documento

| | |
|---|---|
| Título | *Transition to Post-Quantum Cryptography Standards* |
| Número | NIST IR 8547 |
| Estado | **Final**, publicado el 27 de octubre de 2026 (el borrador era del 12 de noviembre de 2024) |
| Autores | Dustin Moody, Ray Perlner, Andrew Regenscheid, Angela Robinson, David Cooper (NIST) |
| DOI | [10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547) |
| Página oficial | <https://csrc.nist.gov/pubs/ir/8547/final> |
| Anuncio | <https://csrc.nist.gov/news/2026/transition-to-pqc-standards-nist-ir-8547> |

## Calendario

| Fecha | Qué pasa | A quién aplica |
|---|---|---|
| Agosto 2024 | Se publican FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) y FIPS 205 (SLH-DSA) | Publicado |
| Octubre 2026 | IR 8547 final: el plan de transición | Publicado |
| Hoy | Tratar la migración como **prioridad operativa actual**: inventario criptográfico, plan de migración y primeras implementaciones | Recomendación general |
| 2 de enero de 2030 | Soporte obligatorio de TLS 1.3 (EO 14306 y OMB M-26-15) | Agencias federales de EE. UU. |
| 31 de diciembre de 2030 | Intercambio de claves poscuántico en los sistemas más sensibles (EO 14412 y OMB M-26-15) | Gobierno federal de EE. UU. |
| Después de 2030 | RSA, ECDSA, EdDSA, DH, MQV y ECDH pasan a **obsoletos** (*deprecated*). Se pueden seguir usando mientras se migra | Estándares y guías del NIST |
| 31 de diciembre de 2031 | Firmas digitales poscuánticas en los sistemas más sensibles | Gobierno federal de EE. UU. |
| Después de 2035 | Esos algoritmos **dejan de estar permitidos** bajo los estándares y guías del NIST. 2035 es también la meta de fin de la migración federal (NSM-10) | Estándares y guías del NIST |

En las tablas del documento, los parámetros de RSA, ECDSA, DH, MQV y ECDH con 112 bits o más de seguridad clásica, y los de EdDSA con 128 bits o más, quedan obsoletos después de 2030 y no permitidos después de 2035.

## Otros puntos del documento que usamos

- **Cosechar ahora, descifrar después.** El documento lo presenta como una de las principales razones de la urgencia y menciona expresamente las historias clínicas como ejemplo de datos con sensibilidad a largo plazo.
- **Las transiciones anteriores tardaron de 10 a 20 años**, desde la publicación del estándar hasta su integración completa.
- **Cifrado simétrico y hash:** AES de 128 bits o más y SHA-256 cumplen al menos la categoría 1 de seguridad poscuántica. Los algoritmos simétricos de 112 bits se retiran en 2030. SHA-1 deja de estar permitido en módulos validados FIPS después de 2030.
- **Soluciones híbridas:** el NIST las acepta como paso intermedio y las admite en la validación FIPS 140, aunque advierte que suman complejidad y que suelen ser temporales.
- **HQC** fue seleccionado como alternativa a ML-KEM; su estándar FIPS está en desarrollo.

## Cómo comunicarlo (sin exagerar)

- Las fechas **no son una prohibición legal mundial.** Rigen bajo los estándares y guías del NIST; las obligaciones con fecha concreta son para el gobierno federal de EE. UU. La industria global suele seguirlas, pero eso es una práctica, no una ley.
- Las fechas **no predicen cuándo llegará** una computadora cuántica capaz de romper el cifrado. Marcan el ritmo de la transición.
- **LCA Quantum Shield no está certificado por el NIST.** Se basa en sus publicaciones públicas.
- El NIST **no** fija un período "2027–2030 para inventariar": pide empezar **ya**. Si se muestra un rango así, presentarlo como recomendación de LCA ITECH, no del NIST.
