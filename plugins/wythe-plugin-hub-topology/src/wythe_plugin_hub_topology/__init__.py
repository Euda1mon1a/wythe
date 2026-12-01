"""Hub & Surface topology plugin for Wythe (#146).

Rolls a web application's Tier-3 display symbols into human-oriented Hubs (workspaces),
classifies cross-hub UI connections as Embedded Views, Peeks (center/side) or Contextual
Handoffs, and attaches Wythe's already-solved Read/Write API doors and Tier-1 tables.
"""

from wythe_plugin_hub_topology.model import SCHEMA_ID, VIEW_KEY

__all__ = ["SCHEMA_ID", "VIEW_KEY"]
__version__ = "0.1.0"
