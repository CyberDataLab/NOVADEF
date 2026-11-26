"""Pydantic models for Asset Registry request/response payloads."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class ContainerRegistryWrite(BaseModel):
    """Payload sent by app.py to register or refresh a scenario container's identity."""
    ip: str
    machine_id: str
    container_id: str
    role: Literal["victim", "attacker"]
    scenario_id: str
    run_id: str


class ContainerRegistryEntry(ContainerRegistryWrite):
    """Stored/returned registry entry, including server-assigned metadata."""
    updated_at: datetime


class ScenarioDeleteResponse(BaseModel):
    """Result of deleting all registry entries belonging to one scenario."""
    scenario_id: str
    deleted_count: int


class HealthResponse(BaseModel):
    """Health check result, including live Redis reachability."""
    status: Literal["ok", "degraded"]
    redis_reachable: bool
