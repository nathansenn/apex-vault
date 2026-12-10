FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONNOUSERSITE=1 OPENBLAS_NUM_THREADS=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 \
    && rm -rf /var/lib/apt/lists/*
COPY constraints.txt requirements-cloud.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements-cloud.txt \
    && python -m pip check
COPY vault/__init__.py vault/cloud.py vault/server.py vault/he.py ./vault/
RUN python -c "import vault.server, uvicorn"
# Railway attaches its root-owned volume at runtime. Boot drops permanently to 10001:10001.
EXPOSE 8080
CMD ["python", "-m", "vault.cloud"]
