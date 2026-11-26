"""FastAPI app assembly: lifespan, router inclusion. Uvicorn's import target."""
from contextlib import asynccontextmanager

from fastapi import FastAPI

import redis_client
from registry_apirouter_endpoints import router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Open the Redis connection on startup, close it on shutdown."""
    await redis_client.get_redis()
    yield
    await redis_client.close_redis()


app = FastAPI(title="NOVADEF Asset Identity Registry", lifespan=lifespan)
app.include_router(router)
