"""Dashboard UI, live feed, demo generator and runtime mode toggle."""

from __future__ import annotations

import re
import time
from pathlib import Path

DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard"


def test_every_dom_id_used_by_app_js_exists_in_html():
    html = (DASHBOARD / "index.html").read_text(encoding="utf-8")
    script = (DASHBOARD / "app.js").read_text(encoding="utf-8")
    html_ids = set(re.findall(r'id="([^"]+)"', html))
    used_ids = set(re.findall(r'\$\("([^"]+)"\)', script))
    missing = sorted(used_ids - html_ids)
    assert not missing, f"app.js references missing DOM ids: {missing}"


def test_dashboard_endpoints_used_by_app_js_are_registered(settings):
    from service.main import create_app

    app = create_app(settings)
    paths = set()
    for route in app.routes:
        if getattr(route, "path", None):
            paths.add(route.path)
        included = getattr(route, "original_router", None)
        if included is not None:
            paths.update(sub.path for sub in included.routes if getattr(sub, "path", None))
    script = (DASHBOARD / "app.js").read_text(encoding="utf-8")
    referenced = set(re.findall(r'(?:apiGet|apiPost)\("([^"?]+)', script))
    assert referenced
    missing = sorted(path for path in referenced if path not in paths)
    assert not missing, f"app.js calls unregistered endpoints: {missing}"


def test_dashboard_page_and_assets(client):
    page = client.get("/ui")
    assert page.status_code == 200
    assert "Zero-Day API Detector" in page.text
    assert "/ui/static/app.js" in page.text

    css = client.get("/ui/static/styles.css")
    assert css.status_code == 200
    assert "accent" in css.text

    js = client.get("/ui/static/app.js")
    assert js.status_code == 200
    assert "EventSource" in js.text

    assert client.get("/ui/static/../service/main.py").status_code == 404
    assert client.get("/ui/static/secrets.txt").status_code == 404


def test_attack_types_catalogue(client):
    body = client.get("/demo/attack-types").json()
    assert "deep_nesting" in body["attack_types"]
    assert "credential_stuffing" in body["attack_types"]


def test_demo_generate_normal_and_attack(client):
    normal = client.post("/demo/generate", json={"kind": "normal"}).json()
    assert normal["ground_truth"] == "normal"
    assert normal["attack_type"] is None
    assert "score" in normal["result"]

    attack = client.post("/demo/generate", json={"kind": "attack", "attack_type": "deep_nesting"}).json()
    assert attack["ground_truth"] == "attack"
    assert attack["attack_type"] == "deep_nesting"
    assert attack["result"]["is_anomaly"] is True
    assert attack["result"]["top_features"]


def test_demo_burst_flags_traffic(client):
    body = client.post(
        "/demo/burst",
        json={"kind": "attack", "attack_type": "header_stuffing", "count": 5, "client_ip": "198.51.100.200"},
    ).json()
    assert body["sent"] == 5
    assert body["flagged"] >= 1
    assert body["anomaly_rate"] > 0
    assert body["sample"]["request_id"]


def test_recent_events_and_alerts_feed(client):
    before = client.get("/recent?limit=10").json()["events"]
    client.post("/demo/generate", json={"kind": "attack", "attack_type": "huge_array"})
    events = client.get("/recent?limit=50").json()["events"]
    assert len(events) >= len(before) + 1
    latest = events[-1]
    assert latest["is_anomaly"] is True
    assert latest["trigger"]["type"] in {"isolation_forest", "univariate"}
    assert len(latest["client_ip_hash"]) == 16

    time.sleep(0.2)  # allow the background alert task to finish
    alerts = client.get("/alerts").json()["alerts"]
    assert alerts
    assert alerts[0]["status"] in {"sent", "suppressed_bootstrap", "suppressed_cooldown"}


def test_runtime_shadow_mode_toggle(client):
    enabled = client.post("/admin/mode", json={"bootstrap": True}).json()
    assert enabled["bootstrap_mode"] is True
    assert enabled["source"] == "override"
    assert client.get("/health").json()["bootstrap_mode"] is True
    assert client.get("/stats").json()["bootstrap_mode"] is True

    attack = client.post("/demo/generate", json={"kind": "attack", "attack_type": "wide_object"}).json()
    assert attack["result"]["bootstrap_mode"] is True

    reset = client.post("/admin/mode", json={"bootstrap": None}).json()
    assert reset["bootstrap_mode"] is False
    assert reset["source"] == "settings"


def test_event_stream_route_registered(settings):
    from service.main import create_app

    app = create_app(settings)
    paths = set()
    for route in app.routes:
        if getattr(route, "path", None):
            paths.add(route.path)
        included = getattr(route, "original_router", None)
        if included is not None:
            paths.update(sub.path for sub in included.routes if getattr(sub, "path", None))
    assert "/events/stream" in paths
    assert "/ui" in paths
    assert "/recent" in paths
