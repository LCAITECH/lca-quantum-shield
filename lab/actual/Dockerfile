# Escenario "actual": un servidor bien configurado hoy, pero sin criptografía poscuántica.
# TLS 1.2-1.3, ECDSA P-256 de 90 días, solo suites ECDHE; SSH moderno sin intercambio poscuántico.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx openssh-server openssl \
 && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /etc/lab \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -days 90 \
      -subj "/CN=actual.lab.test" -addext "subjectAltName=DNS:actual.lab.test" \
      -keyout /etc/lab/key.pem -out /etc/lab/cert.pem

COPY nginx.conf /etc/nginx/nginx.conf
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh /etc/nginx/nginx.conf /etc/ssh/sshd_config && chmod +x /entrypoint.sh

EXPOSE 443 22
ENTRYPOINT ["/entrypoint.sh"]
