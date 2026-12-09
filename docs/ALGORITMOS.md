# Guía rápida de algoritmos

Sin matemática: qué hace cada familia, dónde se usa y cuánto le afecta la computación cuántica.

## Primero, dos aclaraciones

- **Bits y qubits son cosas distintas.** Los algoritmos de cifrado se miden en **bits** (RSA-2048, AES-256). Los **qubits** son la unidad de las computadoras cuánticas. Decir "un cifrado de 256 qubits" está mal.
- **Vulnerable no significa que se pueda romper hoy.** Significa que una computadora cuántica suficientemente grande, que todavía no existe, podría romperlo. Confundir las dos cosas genera falsas alarmas en los clientes.

## Las cinco familias

| Familia | Ejemplos | Para qué se usa | Frente a la computación cuántica | Urgencia de migrar |
|---|---|---|---|---|
| **Clave pública clásica** | RSA-2048, RSA-4096, ECC (ECDSA, ECDH, X25519, P-256, secp256k1) | Intercambio de claves, firmas digitales, certificados, autenticación | **Vulnerable.** El algoritmo de Shor la rompe. Usar claves más grandes no alcanza: RSA-4096 cae igual, solo necesita una máquina más grande. | **Alta** |
| **Cifrado simétrico** | AES-128, AES-256, ChaCha20 | Cifrar datos: discos, bases de datos, comunicaciones | **Resistente.** El algoritmo de Grover reduce el margen de seguridad, pero no lo rompe. AES-256 tiene margen de sobra; AES-128 sigue siendo aceptable para el NIST. | Baja |
| **Funciones hash** | SHA-256, SHA-384, SHA-3 | Huellas digitales de datos, integridad, minería de Bitcoin. **No cifran.** | **Resistente.** Grover la afecta poco en la práctica. | Baja |
| **Poscuántica** | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | Reemplazos de la clave pública clásica: ML-KEM para intercambio de claves; ML-DSA y SLH-DSA para firmas | **Diseñada para resistir.** Es el destino de la migración. | Es la meta |
| **Ya rotos hoy** | RSA-1024, 3DES, RC4, SHA-1, MD5 | Sistemas viejos | Inseguros **ya**, sin computadora cuántica | **Inmediata** |

Por eso, si una auditoría encuentra RSA-2048, AES-256 y SHA-256, **no los trata igual**: RSA es la prioridad. AES-256 y SHA-256 no tienen la misma urgencia.

Según el NIST IR 8547 (versión final, octubre de 2026), la clave pública clásica pasa a estar obsoleta después de 2030 y deja de estar permitida bajo los estándares del NIST después de 2035. AES de 128 bits o más y SHA-256 siguen siendo adecuados. Ver [RESPALDO-NIST.md](RESPALDO-NIST.md).

## ¿Qué cae primero?

No hay un orden garantizado, pero varias estimaciones publicadas indican que romper **ECC-256 requiere menos recursos cuánticos que RSA-2048**. Es decir: en este contexto, ECC no es "más segura" que RSA aunque use claves más cortas. Las dos necesitan migración prioritaria.

## El caso Bitcoin

Bitcoin no está ni más ni menos protegido que un banco: usa mecanismos distintos.

- **Firmas** (ECDSA y Schnorr sobre la curva secp256k1): prueban quién es dueño de los fondos. Son **clave pública clásica**, o sea vulnerables a Shor, sobre todo cuando la clave pública quedó expuesta en la cadena (direcciones reutilizadas, formatos antiguos).
- **SHA-256** (minería e integridad): resistente.

El punto débil de Bitcoin frente a la computación cuántica son las firmas, no la minería ni la cadena de bloques en sí.

## Cómo lo aplica LCA Quantum Shield hoy

Cada informe incluye un **inventario criptográfico detectado**: una tabla con cada algoritmo visto desde afuera, clasificado en estas familias, y su prioridad de migración (Inmediata, Alta, Baja, Destino o, para el borrador Kyber, Reemplazar). Los algoritmos que aparecen en varios lugares, por ejemplo X25519 en TLS y en SSH, se muestran una sola vez con todos los lugares donde se detectaron.

En el puntaje, cada hallazgo se trata así:

| Lo que detecta | Familia | Cómo lo trata |
|---|---|---|
| Intercambio de claves X25519 / ECDHE | Clave pública clásica | Hallazgo alto: el tráfico se puede grabar hoy y descifrar mañana |
| Intercambio X25519MLKEM768 | Poscuántica (híbrida) | Correcto: 35 puntos, el peso más alto del puntaje |
| Solo el borrador X25519Kyber768Draft00 | Poscuántica sin estandarizar | Hallazgo alto: los navegadores ya lo retiraron. En el inventario figura como «Borrador retirado» |
| Transporte de clave RSA en TLS 1.2 | Clave pública clásica, sin secreto perfecto | Medio o crítico: una sola clave rota descifra todo lo grabado |
| Certificado RSA / ECDSA | Clave pública clásica (firma) | Medio: todavía no hay certificados poscuánticos en la Web pública; corresponde estar listo para cambiarlos rápido |
| AES-128 / AES-256 / ChaCha20 | Simétrico | Peso bajo (5 puntos): AES-128 resta solo 1 |
| 3DES, RC4, TLS 1.0/1.1 | Ya rotos u obsoletos | Alto: son problemas de hoy, no cuánticos |
| Certificado con clave RSA o DSA de menos de 2048 bits, o firmado con SHA-1 o MD5 | Ya rotos | Crítico (clave) o alto (firma): son problemas de hoy |
| SSH `mlkem768x25519` / `sntrup761x25519` | Poscuántica (híbrida) | Correcto |
| SSH `ssh-rsa` (firma RSA con SHA-1), `ssh-dss`, intercambios con SHA-1 | Ya rotos u obsoletos | Medio: resta puntos en SSH |
