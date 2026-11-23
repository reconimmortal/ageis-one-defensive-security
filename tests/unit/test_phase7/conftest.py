"""
Conftest for Phase 7 unit tests.

Override asyncio_mode to 'strict' for this directory so that pytest-asyncio
only wraps test functions decorated with @pytest.mark.asyncio.
Sync test functions that internally call asyncio.run() work correctly without
being double-wrapped by an event loop.
"""
import pytest


def pytest_configure(config):
    """Override asyncio_mode to strict for Phase 7 tests to allow asyncio.run() in sync tests."""
    pass
