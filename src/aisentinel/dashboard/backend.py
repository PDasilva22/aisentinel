# This file is part of AISentinel.
#
# AISentinel is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# AISentinel is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with AISentinel. If not, see <https://www.gnu.org/licenses/>.
#


"""AISentinel Dashboard — local web interface for the scanner.

There is no authentication and any path the server can read can be scanned, so
it only answers requests addressed to this machine.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from aisentinel import __version__
from aisentinel.compliance import run_compliance_check
from aisentinel.redteam import run_redteam
from aisentinel.scanner import run_scan

DIR = Path(__file__).parent


def _connect() -> sqlite3.Connection:
    """Open the scan history, creating it on first use."""
    path = Path(
        os.environ.get("AISENTINEL_DB", Path.home() / ".aisentinel" / "scans.db")
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            scan_type TEXT DEFAULT 'scan',
            timestamp TEXT NOT NULL,
            findings_count INTEGER DEFAULT 0,
            critical INTEGER DEFAULT 0,
            high INTEGER DEFAULT 0,
            medium INTEGER DEFAULT 0,
            low INTEGER DEFAULT 0,
            results_json TEXT
        )
    """)
    return conn


class ScanRequest(BaseModel):
    target: str | None = None
    prompt: str | None = None
    scan_type: Literal["scan", "redteam", "compliance"] = "scan"


app = FastAPI(title="AISentinel Dashboard", version=__version__)
app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]"]
)
app.mount("/static", StaticFiles(directory=DIR / "static"), name="static")


@app.post("/api/scan")
def api_scan(request: ScanRequest) -> JSONResponse:
    """Run a scan, prepare a checklist or generate payloads."""
    if request.target and not Path(request.target).exists():
        raise HTTPException(status_code=404, detail="Target not found")

    # Only a scan has findings with a severity.
    counts: dict[str, int] = {}
    if request.scan_type == "redteam":
        data = run_redteam(prompt=request.prompt).to_dict()
    elif request.scan_type == "compliance":
        if not request.target:
            raise HTTPException(status_code=422, detail="A target is required")
        data = run_compliance_check(request.target).to_dict()
    else:
        if not (request.target or request.prompt):
            raise HTTPException(
                status_code=422, detail="A target or prompt is required"
            )
        result = run_scan(target=request.target, prompt=request.prompt)
        data = result.to_dict()
        counts = result.summary

    record = {
        "target": request.target or ("prompt" if request.prompt else "attack library"),
        "scan_type": request.scan_type,
        "timestamp": datetime.now(UTC).isoformat(),
        "findings_count": sum(counts.values()),
        "critical": counts.get("critical", 0),
        "high": counts.get("high", 0),
        "medium": counts.get("medium", 0),
        "low": counts.get("low", 0),
    }
    conn = _connect()
    conn.execute(
        "INSERT INTO scans (target, scan_type, timestamp, findings_count, critical, high, medium, low, results_json) "
        "VALUES (:target, :scan_type, :timestamp, :findings_count, :critical, :high, :medium, :low, :results_json)",
        {**record, "results_json": json.dumps(data)},
    )
    conn.commit()
    conn.close()
    return JSONResponse(content={**record, "results": data})


@app.get("/api/history")
def api_history() -> JSONResponse:
    """Get scan history."""
    conn = _connect()
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()

    return JSONResponse(
        content=[
            {
                "id": r["id"],
                "target": r["target"],
                "scan_type": r["scan_type"],
                "timestamp": r["timestamp"],
                "findings_count": r["findings_count"],
                "critical": r["critical"],
                "high": r["high"],
                "medium": r["medium"],
                "low": r["low"],
            }
            for r in rows
        ]
    )


@app.get("/api/stats")
def api_stats() -> JSONResponse:
    """Get scan statistics."""
    conn = _connect()

    total = conn.execute("SELECT COUNT(*) as n FROM scans").fetchone()["n"]
    critical_total = (
        conn.execute("SELECT SUM(critical) as n FROM scans").fetchone()["n"] or 0
    )
    high_total = conn.execute("SELECT SUM(high) as n FROM scans").fetchone()["n"] or 0
    medium_total = (
        conn.execute("SELECT SUM(medium) as n FROM scans").fetchone()["n"] or 0
    )

    recent = conn.execute(
        "SELECT scan_type, COUNT(*) as n FROM scans GROUP BY scan_type"
    ).fetchall()
    conn.close()

    return JSONResponse(
        content={
            "total_scans": total,
            "total_critical": critical_total,
            "total_high": high_total,
            "total_medium": medium_total,
            "by_type": {r["scan_type"]: r["n"] for r in recent},
        }
    )


@app.get("/")
def dashboard() -> FileResponse:
    """Serve the dashboard HTML."""
    return FileResponse(DIR / "templates" / "index.html")
