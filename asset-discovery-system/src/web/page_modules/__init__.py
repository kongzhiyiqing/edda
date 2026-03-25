# Each page module exposes one render() — that’s the whole API.

from . import overview, assets, statistics, topology, discovery, settings

__all__ = ["overview", "assets", "statistics", "topology", "discovery", "settings"]
