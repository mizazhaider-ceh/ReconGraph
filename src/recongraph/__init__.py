"""ReconGraph — AI-native attack-surface intelligence & agent coordination platform.

Three defining capabilities:
  * Understand  — agents retrieve relevant target intelligence and relationships.
  * Contribute  — agents submit discoveries with evidence and provenance.
  * Coordinate  — agents share knowledge, avoid repeated work, and surface unknowns.
"""

from recongraph.core.schema import NodeType, RelationType, Confidence, ScopeStatus
from recongraph.sdk.client import ReconGraphClient

__all__ = [
    "NodeType",
    "RelationType",
    "Confidence",
    "ScopeStatus",
    "ReconGraphClient",
    "__version__",
]

__version__ = "0.1.0"
