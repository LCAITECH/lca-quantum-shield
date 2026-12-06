# LCA Quantum Shield - sitio público (análisis externo)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN useradd --system --uid 10001 --no-create-home lca

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY quantum_shield ./quantum_shield

USER lca
EXPOSE 8770
CMD ["python", "-m", "uvicorn", "quantum_shield.main:app", "--host", "0.0.0.0", "--port", "8770", "--no-access-log"]
