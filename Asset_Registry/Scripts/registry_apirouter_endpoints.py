"""HTTP endpoints for the Asset Registry: read by container/IP, write and scenario-delete."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status

import redis_client
from auth import require_write_key
from models import ContainerRegistryEntry, ContainerRegistryWrite, HealthResponse, ScenarioDeleteResponse

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """Report API liveness and live Redis reachability."""
    reachable = await redis_client.ping()
    return HealthResponse(status="ok" if reachable else "degraded", redis_reachable=reachable)


@router.get("/registry/by-container/{machine_id}/{container_id}", response_model=ContainerRegistryEntry)
async def read_by_container(machine_id: str, container_id: str) -> ContainerRegistryEntry:
    """Look up a registry entry by its (machine_id, container_id) identity."""
    entry = await redis_client.get_by_container(machine_id, container_id)
    if entry is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No registry entry for this container")
    return entry


@router.get("/registry/by-ip/{ip}", response_model=ContainerRegistryEntry)
async def read_by_ip(ip: str) -> ContainerRegistryEntry:
    """Look up a registry entry by its current IP."""
    entry = await redis_client.get_by_ip(ip)
    if entry is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No registry entry for this IP")
    return entry


@router.get("/registry/by-scenario/{scenario_id}", response_model=list[ContainerRegistryEntry])
async def read_by_scenario(
    scenario_id: str, role: Literal["victim", "attacker"] | None = Query(default=None)
) -> list[ContainerRegistryEntry]:
    """List registry entries for a scenario, optionally filtered by role (e.g. victim)."""
    return await redis_client.get_by_scenario(scenario_id, role)


@router.put(
    "/registry/container/{container_id}",
    response_model=ContainerRegistryEntry,
    dependencies=[Depends(require_write_key)],
)
async def write_container(container_id: str, payload: ContainerRegistryWrite) -> ContainerRegistryEntry:
    """Create or refresh a container's registry entry. Write-key protected."""
    if payload.container_id != container_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "container_id mismatch between path and body")
    return await redis_client.upsert_entry(payload)


@router.delete(
    "/registry/scenario/{scenario_id}",
    response_model=ScenarioDeleteResponse,
    dependencies=[Depends(require_write_key)],
)
async def delete_scenario(scenario_id: str) -> ScenarioDeleteResponse:
    """Delete every registry entry for a torn-down scenario. Write-key protected."""
    count = await redis_client.delete_scenario(scenario_id)
    return ScenarioDeleteResponse(scenario_id=scenario_id, deleted_count=count)
