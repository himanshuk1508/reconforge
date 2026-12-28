"""ReconForge - modular reconnaissance for authorized security testing."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("reconforge")
except PackageNotFoundError:  # pragma: no cover - running from a source checkout
    __version__ = "1.0.0"

__all__ = ["__version__"]
