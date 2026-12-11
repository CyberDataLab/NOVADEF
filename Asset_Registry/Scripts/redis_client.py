"""Async Redis-backed storage for the container identity registry."""
from datetime import datetime, timezone

import redis.asyncio as redis

from api_config import settings
from models import ContainerRegistryEntry, ContainerRegistryWrite

_redis: redis.Redis | None = None


def _compound_id(machine_id: str, container_id: str) -> str:
    """Build the compound (machine_id, container_id) key used as this entry's identity."""
    return f"{machine_id}:{container_id}"


async def get_redis() -> redis.Redis:
    """Return the shared async Redis connection, created lazily on first use."""
    global _redis
    if _redis is None:
        _redis = redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            password=settings.redis_password,
            decode_responses=True,
        )
    return _redis


async def close_redis() -> None:
    """Close the shared Redis connection on app shutdown."""
    global _redis
    if _redis is not None:
        await _redis.aclose()
        _redis = None


async def upsert_entry(entry: ContainerRegistryWrite) -> ContainerRegistryEntry:
    """Write or refresh a container's registry entry and its secondary indexes."""
    r = await get_redis()
    compound_id = _compound_id(entry.machine_id, entry.container_id)
    full_entry = ContainerRegistryEntry(**entry.model_dump(), updated_at=datetime.now(timezone.utc))
    ttl = settings.registry_entry_ttl_seconds

    async with r.pipeline(transaction=True) as pipe:
        pipe.set(f"registry:by_container:{compound_id}", full_entry.model_dump_json(), ex=ttl)
        pipe.set(f"registry:by_ip:{entry.ip}", compound_id, ex=ttl)
        pipe.sadd(f"registry:scenario_members:{entry.scenario_id}", compound_id)
        pipe.expire(f"registry:scenario_members:{entry.scenario_id}", ttl)
        await pipe.execute()
    return full_entry


async def get_by_container(machine_id: str, container_id: str) -> ContainerRegistryEntry | None:
    """Look up an entry directly by its (machine_id, container_id) identity."""
    r = await get_redis()
    raw = await r.get(f"registry:by_container:{_compound_id(machine_id, container_id)}")
    return ContainerRegistryEntry.model_validate_json(raw) if raw else None


async def get_by_ip(ip: str) -> ContainerRegistryEntry | None:
    """Resolve an IP to its registry entry via the secondary index."""
    r = await get_redis()
    compound_id = await r.get(f"registry:by_ip:{ip}")
    if not compound_id:
        return None
    raw = await r.get(f"registry:by_container:{compound_id}")
    return ContainerRegistryEntry.model_validate_json(raw) if raw else None


async def get_by_scenario(scenario_id: str, role: str | None = None) -> list[ContainerRegistryEntry]:
    """List registry entries for a scenario, optionally filtered by role, via the scenario_members index."""
    r = await get_redis()
    compound_ids = await r.smembers(f"registry:scenario_members:{scenario_id}")
    entries: list[ContainerRegistryEntry] = []
    for compound_id in compound_ids:
        raw = await r.get(f"registry:by_container:{compound_id}")
        if not raw:
            continue
        entry = ContainerRegistryEntry.model_validate_json(raw)
        if role is None or entry.role == role:
            entries.append(entry)
    return entries


async def delete_scenario(scenario_id: str) -> int:
    """Delete every registry entry belonging to a scenario, including its IP index entries."""
    r = await get_redis()
    members_key = f"registry:scenario_members:{scenario_id}"
    compound_ids = await r.smembers(members_key)
    deleted = 0
    for compound_id in compound_ids:
        raw = await r.get(f"registry:by_container:{compound_id}")
        if raw:
            entry = ContainerRegistryEntry.model_validate_json(raw)
            await r.delete(f"registry:by_ip:{entry.ip}")
        deleted += await r.delete(f"registry:by_container:{compound_id}")
    await r.delete(members_key)
    return deleted


async def ping() -> bool:
    """Check live Redis reachability, used by the health endpoint."""
    try:
        r = await get_redis()
        return bool(await r.ping())
    except Exception:
        return False
