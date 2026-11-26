#!/usr/bin/env python3
"""Entrypoint: waits for Redis, then launches the FastAPI app via uvicorn."""
import os
import socket
import subprocess
import sys
import time


def wait_for_redis(host: str, port: int, max_attempts: int = 30) -> bool:
    """Poll Redis's TCP port until it accepts connections or attempts run out."""
    for attempt in range(1, max_attempts + 1):
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            print(f"Redis not ready yet ({attempt}/{max_attempts})...")
            time.sleep(2)
    return False


def main() -> None:
    """Wait for Redis, then exec uvicorn against registry_api:app."""
    redis_host = os.getenv("REDIS_HOST")
    redis_port = int(os.getenv("REDIS_PORT"))
    api_port = os.getenv("ASSET_REGISTRY_API_PORT", "8004")

    if not wait_for_redis(redis_host, redis_port):
        print("Redis never became reachable, aborting startup")
        sys.exit(1)

    subprocess.run(
        ["uvicorn", "registry_api:app", "--host", "0.0.0.0", "--port", api_port],
        check=True,
        cwd="/home/asset_registry_api",
    )


if __name__ == "__main__":
    main()
