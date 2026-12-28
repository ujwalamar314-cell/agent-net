"""Smoke tests for Step 0 project setup."""

import importlib


def test_package_imports():
    """Verify core packages can be imported."""
    for mod in ("agentnet", "agentnet.hub", "agentnet.tasks", "agentnet.agents", "attacks"):
        assert importlib.import_module(mod) is not None
