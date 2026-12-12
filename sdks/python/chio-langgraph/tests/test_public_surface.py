"""The approval node and its helper types are not part of the package."""

import importlib

import pytest

import chio_langgraph

REMOVED = (
    "chio_approval_node",
    "ApprovalRequestPayload",
    "ApprovalResolution",
    "ApprovalDispatcher",
    "ApprovalPolicy",
    "ApprovalPolicyDecision",
)


@pytest.mark.parametrize("name", REMOVED)
def test_removed_name_is_not_exported(name: str) -> None:
    assert not hasattr(chio_langgraph, name)
    assert name not in chio_langgraph.__all__


def test_approval_module_is_gone() -> None:
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("chio_langgraph.approval")


def test_chio_approval_node_is_not_importable() -> None:
    with pytest.raises(ImportError):
        from chio_langgraph import chio_approval_node  # noqa: F401
