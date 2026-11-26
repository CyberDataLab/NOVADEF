FROM python:3.12-slim

WORKDIR /home/asset_registry_api

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    fastapi==0.115.6 \
    uvicorn[standard]==0.34.0 \
    pydantic==2.10.3 \
    pydantic-settings==2.7.0 \
    redis[hiredis]==5.2.0

COPY Scripts/api_config.py /home/asset_registry_api/
COPY Scripts/models.py /home/asset_registry_api/
COPY Scripts/auth.py /home/asset_registry_api/
COPY Scripts/redis_client.py /home/asset_registry_api/
COPY Scripts/registry_apirouter_endpoints.py /home/asset_registry_api/
COPY Scripts/registry_api.py /home/asset_registry_api/
COPY Docker/Entrypoints/entrypoint_asset_registry_api.py /home/asset_registry_api/

RUN useradd -m -u 1000 registryapi && \
    chown -R registryapi:registryapi /home/asset_registry_api && \
    chmod +x /home/asset_registry_api/entrypoint_asset_registry_api.py

USER registryapi

EXPOSE 8004

ENTRYPOINT ["python3", "/home/asset_registry_api/entrypoint_asset_registry_api.py"]
