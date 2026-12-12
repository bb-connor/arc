"""Chio LangGraph integration.

Wraps LangGraph (:mod:`langgraph`) so every node transition in a state
graph flows through the Chio sidecar for capability-scoped authorization.

Public surface
--------------

* :class:`ChioProcessToolNode` -- execute tools through an authenticated Chio
  process using persisted graph identities and kernel recovery. Definitions
  use :class:`ProcessTool`; errors stop the graph as :class:`ChioProcessToolError`.
* :func:`chio_node` -- wrap a LangGraph node callable so each dispatch
  evaluates through the Chio sidecar before the wrapped body runs. A
  deny verdict raises :class:`ChioLangGraphError`.
* :class:`ChioGraphConfig` -- graph-level capability wiring, including
  per-node scopes and the subgraph scope ceiling.
* :class:`ChioLangGraphError` / :class:`ChioLangGraphConfigError` --
  error types.
"""

from chio_langgraph.errors import ChioLangGraphConfigError, ChioLangGraphError
from chio_langgraph.nodes import chio_node
from chio_langgraph.process import (
    ChioProcessToolError,
    ChioProcessToolNode,
    ProcessTool,
    process_operation_key,
)
from chio_langgraph.scoping import ChioGraphConfig, enforce_subgraph_ceiling

__all__ = [
    "ChioGraphConfig",
    "ChioLangGraphConfigError",
    "ChioLangGraphError",
    "ChioProcessToolError",
    "ChioProcessToolNode",
    "ProcessTool",
    "process_operation_key",
    "chio_node",
    "enforce_subgraph_ceiling",
]
