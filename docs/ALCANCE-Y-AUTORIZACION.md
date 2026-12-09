# Alcance y autorización

## Dos tipos de análisis, dos niveles de permiso

| | Análisis externo (External) | Auditoría interna (Internal) |
|---|---|---|
| **Qué mira** | Lo que la empresa expone a internet | La infraestructura dentro de la red del cliente |
| **Cómo** | Saludos TLS y SSH, igual que un navegador | Agente, escáner interno o acceso remoto controlado |
| **Autorización** | Dominio propio o autorización expresa del dueño; el sitio pide confirmarlo antes de cada análisis | **Siempre expresa y por escrito**, antes de empezar |
| **Estado** | Disponible en [quantum.lcaitech.com](https://quantum.lcaitech.com) | Agente v1 para Linux disponible ([AGENTE.md](AGENTE.md)); sin validación independiente todavía |

## Análisis externo

### Qué ve y qué no

Es como inspeccionar un edificio desde la calle: se evalúan puertas y ventanas, no las cajas fuertes.

| Ve | No ve |
|---|---|
| Certificado digital del sitio y su cadena | Bases de datos y servidores internos |
| Versiones de TLS y suites de cifrado | Cifrado de backups y discos |
| Intercambio de claves poscuántico o híbrido | VPN y comunicaciones entre sistemas |
| Algoritmos SSH (si el puerto 22 está expuesto) | Aplicaciones, librerías y firmas de código |
| | Proveedores e integraciones |

### Cómo leer el puntaje

Si un banco saca 94/100, eso significa que **sus servicios externos analizados** obtuvieron 94 según esta metodología. **No** significa que el banco esté preparado en un 94 % para la computación cuántica. La interfaz y el informe PDF lo aclaran en cada resultado. No hay que presentarlo nunca de otra forma: ni en ventas, ni en redes, ni en una reunión.

Además, una gran empresa suele estar detrás de una CDN (Cloudflare, Akamai, etc.). En ese caso, el puntaje refleja en buena parte la configuración de la CDN y no la del servidor propio de la empresa.

### Cuándo pedir permiso

El análisis externo es pasivo: no intenta autenticarse, no explota nada y equivale a lo que hace un navegador al abrir el sitio. Aun así, la regla es la de los términos del sitio: **solo dominios propios o de terceros que lo hayan autorizado expresamente.**

- **Dominios propios:** sin problema.
- **Clientes:** dejar por escrito que lo autorizaron (un correo alcanza).
- **Prospectos (antes de que sean clientes):** primero el permiso, después el análisis. Para abrir la conversación, invitarlos a analizarse ellos mismos.
- **Nunca** publicar puntajes ni rankings de empresas de terceros sin su consentimiento.
- La sonda SSH abre una conexión al puerto 22. Algunas empresas la registran como intento de acceso: otra razón para avisar antes.

### Revisar un certificado a mano

La [revisión a mano](https://quantum.lcaitech.com/certificado/) no se conecta a ningún lado: analiza el certificado que se pega o se sube. Mirar el certificado que una página le muestra a quien la visita es lo que hace cualquier navegador, pero **eso no autoriza a probar nada más en esa red**. Si aparece un problema en una organización ajena, se le avisa en privado; no se publica sin su permiso, y menos antes de que lo corrija.

## Recomendaciones: quién decide

LCA Quantum Shield **informa y recomienda, pero no ejecuta**. Esto se aclara al principio y al final de cada informe y junto a cada configuración sugerida:

- **El informe es orientativo.** Los resultados requieren validación técnica y legal por parte de la organización del cliente.
- **Ningún cambio se aplica automáticamente** ni sin la aprobación expresa del cliente. La herramienta no tiene forma de modificar nada: solo observa.
- **Antes de aplicar una configuración** hay que verificar si pertenece al servidor propio o a un proveedor (CDN como Cloudflare, nube, hosting), probarla en un entorno de prueba y comprobar que no afecte a clientes o sistemas antiguos.
- **La última palabra es del cliente:** aplicar, descartar o dejar la recomendación para más adelante, después de consultarlo con su equipo técnico y legal.

## Auditoría interna

### La regla

**Sin autorización expresa y por escrito del cliente, no se toca nada interno.** Ni con permiso verbal, ni "porque el gerente dijo que sí" por teléfono.

En Argentina, acceder sin autorización a un sistema informático de acceso restringido es delito: artículo 153 bis del Código Penal, incorporado por la Ley 26.388. Si en la auditoría aparecen datos personales, también rige la Ley 25.326 de Protección de Datos Personales. **Los modelos de contrato y autorización tiene que revisarlos un abogado.**

### Lista de control antes de empezar

- [ ] **Acuerdo de confidencialidad** (NDA) firmado por ambas partes.
- [ ] **Autorización escrita**, firmada por alguien con facultades para darla (no cualquier empleado).
- [ ] **Alcance definido:** qué equipos, IP, redes y aplicaciones entran, y cuáles quedan explícitamente afuera.
- [ ] **Modalidad acordada:** agente local, escáner interno o acceso remoto.
- [ ] **Ventana horaria** para correr el análisis y un **contacto de emergencia** del lado del cliente.
- [ ] **Credenciales de solo lectura**, creadas para la auditoría y dadas de baja al terminar.
- [ ] **Qué pasa con los datos al final:** dónde se guardan, cuánto tiempo y cómo se destruyen.

### Principios técnicos

- **Solo lectura.** Nunca modificar configuraciones, servicios ni archivos.
- **Nunca extraer claves privadas.** Se registra el tipo de clave, el algoritmo y el tamaño, no la clave.
- **Mínimo acceso a información.** Se inventaria la criptografía, no el contenido de las bases de datos ni de los documentos.
- **Registro de todo lo que se hizo**, entregable al cliente si lo pide.

### Modalidades

| Modalidad | Qué es | Cuándo conviene |
|---|---|---|
| Escáner portátil | Herramienta que corre un técnico una sola vez, con el cliente presente, y que no queda instalada | **Primera versión recomendada:** pasa más fácil por el área de seguridad del cliente |
| Escáner interno | Máquina virtual o contenedor Docker dentro de la red, que analiza los equipos autorizados | Redes grandes o auditorías periódicas |
| Agente local | Programa instalado en cada servidor Windows o Linux | Monitoreo continuo (nivel Enterprise) |
| Auditoría remota | Acceso por VPN con credenciales de permisos limitados | Clientes en otras ciudades |

El **«agente interno» v1** que ya está disponible es la primera de estas modalidades, el escáner portátil: se ejecuta una vez y no queda instalado.

¿Por qué no empezar por un agente instalado? Instalar software permanente en los servidores de un banco requiere aprobaciones de seguridad que pueden llevar meses. Una herramienta que se ejecuta una vez y no queda instalada es más fácil de aprobar y alcanza para el primer informe interno. El agente instalado tiene sentido después, cuando el cliente contrata el monitoreo continuo.
