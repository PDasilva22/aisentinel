#!/usr/bin/env python3
"""Launch script for AISentinel Dashboard"""
import os
import sys

# Add the project root to PYTHONPATH
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, project_root)

import uvicorn

def main():
    """Launch the AISentinel dashboard"""
    uvicorn.run(
        "aisentinel.dashboard.backend:app", 
        host="0.0.0.0", 
        port=8000, 
        reload=True
    )

if __name__ == "__main__":
    main()