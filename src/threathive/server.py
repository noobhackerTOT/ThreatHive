"""FastAPI server providing REST API and WebSocket for the dashboard."""

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from .analyzer import AttackAnalyzer
from .ioc_extractor import IOCExtractor
from .intel_engine import IntelEngine
from .alert_engine import AlertEngine
from .collector import EventCollector
from .config import settings
from .profiler import AttackerProfiler
from .redis_bridge import RedisBridge

logger = logging.getLogger(__name__)

# Global instances
collector: EventCollector
redis_bridge: RedisBridge
analyzer = AttackAnalyzer()
ioc_extractor = IOCExtractor()
profiler = AttackerProfiler()
ws_clients: set[WebSocket] = set()
intel_engine: IntelEngine
alert_engine: AlertEngine


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown lifecycle."""
    global collector, redis_bridge, intel_engine, alert_engine

    # Startup
    logging.basicConfig(level=logging.INFO)
    logger.info("Starting ThreatHive API server...")

    redis_bridge = RedisBridge()
    await redis_bridge.connect()

    collector = EventCollector(redis_bridge)
    await collector.connect()

    intel_engine = IntelEngine(redis_bridge)
    alert_engine = AlertEngine(collector)

    # Start Redis subscriber task for dashboard broadcast
    asyncio.create_task(broadcast_events())

    logger.info("ThreatHive API ready on %s:%d", settings.api_host, settings.api_port)
    yield

    # Shutdown
    await intel_engine.close()
    await collector.disconnect()
    await redis_bridge.disconnect()
    logger.info("ThreatHive API shut down")


app = FastAPI(
    title="ThreatHive API",
    description="Multi-protocol honeypot cluster and threat hunting platform",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static dashboard
dashboard_path = Path(__file__).parent.parent.parent / "dashboard"
if dashboard_path.exists():
    app.mount("/dashboard", StaticFiles(directory=str(dashboard_path), html=True), name="dashboard")


@app.get("/")
async def root():
    """Redirect to dashboard."""
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url="/dashboard/index.html")


async def broadcast_events() -> None:
    """Listen to Redis pub/sub and broadcast events to all WebSocket clients."""
    try:
        async for event in redis_bridge.subscribe(settings.redis_channel):
            dead_clients = set()
            for ws in ws_clients:
                try:
                    await ws.send_json(event)
                except Exception:
                    dead_clients.add(ws)
            ws_clients.difference_update(dead_clients)
    except asyncio.CancelledError:
        pass


# ── REST Endpoints ──────────────────────────────────────────────

@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "threathive"}


@app.get("/api/attacks")
async def list_attacks(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    protocol: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
):
    """List attack events with optional filters."""
    attacks = await collector.get_attacks(
        limit=limit, offset=offset,
        protocol=protocol, attacker_ip=ip,
    )
    return {"count": len(attacks), "attacks": attacks}


@app.get("/api/stats")
async def get_stats():
    """Get aggregate attack statistics."""
    return await collector.get_stats()


@app.get("/api/analyze")
async def analyze_attacks(
    limit: int = Query(100, ge=1, le=500),
):
    """Analyze recent attacks for patterns, scanning, and brute force."""
    attacks = await collector.get_attacks(limit=limit)
    scanners = analyzer.detect_scanning(attacks)
    brute_forcers = analyzer.detect_brute_force(attacks)

    # Classify each attack
    classified = []
    for a in attacks[:50]:
        result = analyzer.classify(a)
        a["category"] = result.category.value
        a["tags"] = result.tags
        a["confidence"] = result.confidence
        a["analysis"] = result.details
        classified.append(a)

    return {
        "scanners": scanners,
        "brute_force": brute_forcers,
        "classified": classified,
    }


@app.get("/api/iocs")
async def get_iocs(
    limit: int = Query(100, ge=1, le=500),
):
    """Extract IOCs from recent attacks."""
    attacks = await collector.get_attacks(limit=limit)
    iocs_by_ip = ioc_extractor.extract_all(attacks)

    result = {}
    for ip, iocs in iocs_by_ip.items():
        result[ip] = {
            "ipv4": iocs.ipv4,
            "domains": iocs.domains,
            "urls": iocs.urls,
            "hashes": iocs.hashes,
            "emails": iocs.emails,
            "cves": iocs.cves,
            "total": iocs.total,
        }

    return {"iocs_by_ip": result}


@app.get("/api/intel/{ip}")
async def get_intel(ip: str):
    """Look up threat intelligence for an IP."""
    result = await intel_engine.lookup(ip)
    if result:
        return {
            "ip": result.ip,
            "abuse_score": result.abuse_score,
            "total_reports": result.total_reports,
            "country": result.country,
            "isp": result.isp,
            "domain": result.domain,
            "last_reported": result.last_reported,
            "usage_type": result.usage_type,
            "is_public": result.is_public,
        }
    return {"ip": ip, "found": False, "note": "No intel available (private IP or API key not set)"}


@app.get("/api/reputation/{ip}")
async def get_reputation(ip: str):
    """Compute reputation score for an IP."""
    attacks = await collector.get_attacks(limit=500, attacker_ip=ip)
    event_types = list(set(a.get("action", "") for a in attacks))
    reputation = await intel_engine.compute_reputation(
        ip, len(attacks), event_types
    )
    return reputation


@app.get("/api/alerts")
async def get_alerts(limit: int = Query(50, ge=1, le=200)):
    """Get recent security alerts and evaluate new ones."""
    # Evaluate new alerts
    attacks = await collector.get_attacks(limit=limit)
    new_alerts = await alert_engine.evaluate(attacks)

    # Get persisted alerts
    recent = await alert_engine.get_recent(limit)

    return {
        "new_alerts": [
            {
                "rule_name": a.rule_name,
                "severity": a.severity.value,
                "attacker_ip": a.attacker_ip,
                "description": a.description,
            }
            for a in new_alerts
        ],
        "recent": recent,
    }


@app.get("/api/profile/{ip}")
async def get_profile(ip: str):
    """Get an attacker's profile with timeline."""
    attacks = await collector.get_attacks(limit=500, attacker_ip=ip)
    if not attacks:
        return {"ip": ip, "found": False}

    # Get reputation
    rep = await intel_engine.compute_reputation(ip, len(attacks),
        list(set(a.get("action", "") for a in attacks)))

    profile = profiler.build_profile(
        attacks,
        reputation=rep.get("reputation_score", 0),
        country=rep.get("components", {}).get("abuseipdb", {}).get("country", ""),
        isp=rep.get("components", {}).get("abuseipdb", {}).get("isp", ""),
    )
    return profile.to_dict()


# ── WebSocket ────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    """WebSocket endpoint for real-time attack event streaming."""
    await ws.accept()
    ws_clients.add(ws)
    logger.info("WebSocket client connected (total: %d)", len(ws_clients))
    try:
        # Keep connection alive
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        ws_clients.discard(ws)
        logger.info("WebSocket client disconnected (total: %d)", len(ws_clients))


def main():
    """Entry point for running the API server."""
    import uvicorn
    uvicorn.run(
        "threathive.server:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=True,
        log_level="info",
    )


if __name__ == "__main__":
    main()
