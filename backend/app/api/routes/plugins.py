"""Unified plugin inventory endpoint (#148)."""

from __future__ import annotations

from fastapi import APIRouter

from app.schemas.atlas import PluginInventory
from app.services.plugin_inventory import build_plugin_inventory

router = APIRouter()


@router.get("", response_model=PluginInventory)
def get_plugin_inventory() -> PluginInventory:
    """Every plugin in one vocabulary: active, disabled, blocked, failed, shadowed, available.

    Same model as `wythe plugins --json` and the MCP `wythe_plugins` tool. Local opt-in
    plugins are never loaded by the server, so `allow_local_plugins` is always false here.
    """
    return build_plugin_inventory(allow_local_plugins=False)
