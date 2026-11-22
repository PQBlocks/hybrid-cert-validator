"""S1 slice test: the package imports and exposes __version__ = 0.1.0."""
import importlib


def test_import_smoke():
    """The packaging scaffold imports cleanly and exposes a version."""
    pkg = importlib.import_module("pqblocks.hybrid_cert_validator")
    assert hasattr(pkg, "__version__"), "Package missing __version__"
    assert pkg.__version__ == "0.1.0"