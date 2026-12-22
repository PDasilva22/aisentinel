#!/usr/bin/env python3
"""Launch script for AISentinel Dashboard. Only reachable from this machine."""

import uvicorn


def main() -> None:
    """Launch the AISentinel dashboard"""
    uvicorn.run("aisentinel.dashboard.backend:app", host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
