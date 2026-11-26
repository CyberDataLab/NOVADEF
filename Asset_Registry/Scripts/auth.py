"""Write-endpoint authorization via a shared secret header."""
from fastapi import Header, HTTPException, status

from api_config import settings


async def require_write_key(x_registry_write_key: str = Header(...)) -> None:
    """Raise 403 unless the caller presents the correct write key."""
    if x_registry_write_key != settings.registry_write_key:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Invalid or missing write key")
