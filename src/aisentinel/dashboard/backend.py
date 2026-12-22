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


"""AISentinel Dashboard — FastAPI backend with real scanning."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

# Database setup
DATABASE_PATH = os.path.expanduser("~/.aisentinel/scans.db")
os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)


def _init_db():
    conn = sqlite3.connect(DATABASE_PATH)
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
            results_json TEXT,
            risk_score REAL DEFAULT 0.0
        )
    """)
    conn.commit()
    conn.close()


_init_db()


# Request/Response models
class ScanRequest(BaseModel):
    target: str | None = None
    prompt: str | None = None
    scan_type: str = "scan"  # scan, redteam, compliance


# FastAPI App
DIR = Path(__file__).parent
app = FastAPI(title="AISentinel Dashboard", version="0.1.0")
app.mount("/static", StaticFiles(directory=str(DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(DIR / "templates"))


@app.post("/api/scan")
async def api_scan(request: ScanRequest) -> JSONResponse:
    """Run a real AISentinel scan."""
    from aisentinel.compliance import run_compliance_check
    from aisentinel.redteam import run_redteam
    from aisentinel.scanner import run_scan

    timestamp = datetime.utcnow().isoformat()

    if request.scan_type == "redteam":
        result = run_redteam(prompt=request.prompt, target=request.target)
        data = result.to_dict()
        summary = result.summary
        findings_count = result.attacks_total
        critical = sum(1 for r in result.results if r.severity == "critical")
        high = sum(1 for r in result.results if r.severity == "high")
        medium = sum(1 for r in result.results if r.severity == "medium")
        low = sum(1 for r in result.results if r.severity == "low")
        risk_score = result.risk_score

    elif request.scan_type == "compliance":
        result = run_compliance_check(request.target or ".")
        data = result.to_dict()
        summary = result.summary
        findings_count = summary["total_checks"]
        critical = 0
        high = summary["statuses"].get("fail", 0)
        medium = summary["statuses"].get("warning", 0)
        low = summary["statuses"].get("pass", 0)
        risk_score = summary["compliance_score"] / 100.0

    else:
        result = run_scan(target=request.target, prompt=request.prompt)
        data = result.to_dict()
        summary = result.summary
        findings_count = len(result.findings)
        critical = summary.get("critical", 0)
        high = summary.get("high", 0)
        medium = summary.get("medium", 0)
        low = summary.get("low", 0)
        max_sev = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}
        risk_score = max(
            (max_sev.get(f.severity, 0) for f in result.findings), default=0.0
        )

    # Save to database
    conn = sqlite3.connect(DATABASE_PATH)
    conn.execute(
        "INSERT INTO scans (target, scan_type, timestamp, findings_count, critical, high, medium, low, results_json, risk_score) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            request.target or request.prompt or "unknown",
            request.scan_type,
            timestamp,
            findings_count,
            critical,
            high,
            medium,
            low,
            json.dumps(data),
            risk_score,
        ),
    )
    conn.commit()
    conn.close()

    return JSONResponse(
        content={
            "target": request.target or request.prompt or "unknown",
            "scan_type": request.scan_type,
            "timestamp": timestamp,
            "findings_count": findings_count,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "risk_score": risk_score,
            "results": data,
        }
    )


@app.get("/api/history")
async def api_history() -> JSONResponse:
    """Get scan history."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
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
                "risk_score": r["risk_score"],
            }
            for r in rows
        ]
    )


@app.get("/api/stats")
async def api_stats() -> JSONResponse:
    """Get scan statistics."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row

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


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Serve the dashboard HTML."""
    return templates.TemplateResponse("index.html", {"request": request})
