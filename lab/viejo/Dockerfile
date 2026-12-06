# Escenario "viejo": lo que todavía se encuentra en servidores sin mantenimiento.
# TLS 1.0-1.2 sin TLS 1.3, certificado RSA-1024 firmado con SHA-1, transporte de clave RSA
# preferido, y SSH con SHA-1 y 3DES. INSEGURO A PROPÓSITO.
# Nota: nginx pide DES-CBC3-SHA, pero el OpenSSL de Debian 12 no trae 3DES para TLS,
# así que el servidor no lo ofrece (y el escáner no debe reportarlo).
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx openssh-server openssl \
 && rm -rf /var/lib/apt/lists/*

# OpenSSL de Debian bloquea TLS 1.0 y claves chicas por defecto: se habilita solo acá.
COPY openssl.cnf /etc/lab/openssl.cnf
RUN sed -i 's/\r$//' /etc/lab/openssl.cnf
ENV OPENSSL_CONF=/etc/lab/openssl.cnf

RUN openssl req -x509 -newkey rsa:1024 -sha1 -nodes -days 825 \
      -subj "/CN=viejo.lab.test" -addext "subjectAltName=DNS:viejo.lab.test" \
      -keyout /etc/lab/key.pem -out /etc/lab/cert.pem

COPY nginx.conf /etc/nginx/nginx.conf
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh /etc/nginx/nginx.conf /etc/ssh/sshd_config && chmod +x /entrypoint.sh

EXPOSE 443 22
ENTRYPOINT ["/entrypoint.sh"]
