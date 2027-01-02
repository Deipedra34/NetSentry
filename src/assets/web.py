"""The dashboard's device endpoints (registered by create_app() in
src/web.py when assets.enabled is on)."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from flask import Flask, jsonify, request

from src.assets import admin, store
from src.assets.models import ROLES, STATES, Asset
from src.assets.store import SORTS, AssetFilter
from src.auth import login_required
from src.config import AssetsConfig
from src.database import Database

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 200
MAX_SEARCH_LENGTH = 100
# the largest id sqlite can store
MAX_ID = 2**63 - 1
NOT_FOUND = "There is no such device."
# parameter -> the values it may have
_CHOICES: Dict[str, Tuple[str, ...]] = {
    "state": STATES, "role": ROLES, "online": ("true", "false"), "sort": tuple(SORTS),
}


class BadParameter(ValueError):
    """A query parameter that can't be used; the message names it and never
    repeats its value."""


def _choice(name: str) -> Optional[str]:
    value = request.args.get(name) or None
    if value is not None and value not in _CHOICES[name]:
        raise BadParameter(f"{name} must be one of: {', '.join(_CHOICES[name])}")
    return value


def _text(name: str) -> Optional[str]:
    value = request.args.get(name, "").strip() or None
    if value is not None and len(value) > MAX_SEARCH_LENGTH:
        raise BadParameter(f"{name} must be at most {MAX_SEARCH_LENGTH} characters")
    return value


def _time(name: str) -> Optional[float]:
    value = request.args.get(name) or None
    if value is None:
        return None
    try:
        # "+00:00" arrives as " 00:00" when a client doesn't encode it, and
        # Python 3.10 doesn't read a final "Z"
        text = value.replace(" ", "+") if "T" in value else value
        moment = datetime.fromisoformat(f"{text[:-1]}+00:00" if text.endswith("Z") else text)
        return (moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment).timestamp()
    except (ValueError, OverflowError):
        raise BadParameter(f"{name} must be an ISO 8601 time") from None


def _filters() -> AssetFilter:
    online = _choice("online")
    return AssetFilter(
        state=_choice("state"), online=None if online is None else online == "true", role=_choice("role"),
        vendor=_text("vendor"), interface=_text("interface"), search=_text("search"),
        since=_time("since"), until=_time("until"),
    )


def _page() -> Tuple[int, int]:
    """(page, per_page) from ?page= (1-based) and ?per_page=, clamped."""
    page = min(max(1, request.args.get("page", default=1, type=int) or 1), 10**9)
    per_page = request.args.get("per_page", default=DEFAULT_PAGE_SIZE, type=int) or DEFAULT_PAGE_SIZE
    return page, min(max(1, per_page), MAX_PAGE_SIZE)


def init_assets(app: Flask, database: Database, settings: AssetsConfig) -> None:
    """Registers the endpoints. Reading is for everyone signed in."""

    def online_since() -> float:
        return time.time() - settings.online_threshold_minutes * 60

    def entry(asset: Asset) -> Dict[str, Any]:
        """A device as the list shows it."""
        return {
            **asset.to_dict(),
            "online": asset.last_seen >= online_since(),
            "addresses": [address.to_dict() for address in asset.recent_addresses()],
            "service_count": len(asset.services),
        }

    @app.route("/api/devices")
    @login_required
    def api_devices() -> Any:
        """Devices, paginated with ?page= and ?per_page=, sorted with
        ?sort= and filtered with ?state=, ?online=, ?role=, ?vendor=,
        ?interface=, ?search=, ?since= and ?until= (ISO times)."""
        try:
            filters, sort = _filters(), _choice("sort") or "last_seen"
        except BadParameter as exc:
            return jsonify({"error": str(exc)}), 400
        page, per_page = _page()
        with database.transaction() as conn:
            assets, total = store.list_assets(conn, filters, online_since(), per_page, (page - 1) * per_page, sort)
            summary = store.summary(conn, online_since())
        return jsonify({
            "entries": [entry(asset) for asset in assets], "page": page, "per_page": per_page, "total": total,
            "pages": max(1, -(-total // per_page)), "summary": summary,
        })

    @app.route("/api/devices/summary")
    @login_required
    def api_device_summary() -> Any:
        """Devices in all, online and unknown, for the dashboard's cards."""
        with database.transaction() as conn:
            return jsonify(store.summary(conn, online_since()))

    @app.route("/api/devices/<int:asset_id>")
    @login_required
    def api_device(asset_id: int) -> Any:
        """One device with its addresses, services and audit log."""
        with database.transaction() as conn:
            asset = store.get_asset(conn, asset_id) if asset_id <= MAX_ID else None
            if asset is None:
                return jsonify({"error": NOT_FOUND}), 404
            store.fill_details(conn, [asset])
            audit = store.audit_for(conn, admin.target(asset))
        return jsonify({
            **entry(asset),
            "services": [asset.services[key].to_dict() for key in sorted(asset.services)],
            "audit": [item.to_dict() for item in audit],
        })
