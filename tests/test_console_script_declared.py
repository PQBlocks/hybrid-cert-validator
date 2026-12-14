"""Test that the console script entry point is declared in pyproject.toml."""
import os
import tomllib
from pathlib import Path


def test_console_script_declared():
    """Verify pyproject.toml declares the console script 'pqblocks-hybrid-cert-validate'."""
    import pytest
    lane_root = Path(__file__).resolve().parent.parent
    pyproject_path = lane_root / "pyproject.toml"
    if not pyproject_path.exists():
        pytest.skip("pyproject.toml not found in isolated test root")
    
    with open(pyproject_path, "rb") as f:
        config = tomllib.load(f)
    
    # Check [project.scripts] section
    scripts = config.get("project", {}).get("scripts", {})
    assert "pqblocks-hybrid-cert-validate" in scripts, (
        f"Console script 'pqblocks-hybrid-cert-validate' not declared in [project.scripts]. "
        f"Found scripts: {list(scripts.keys())}"
    )
    
    # Verify it points to the correct module path
    entry = scripts["pqblocks-hybrid-cert-validate"]
    assert "pqblocks.hybrid_cert_validator" in entry, (
        f"Console script entry '{entry}' does not point to pqblocks.hybrid_cert_validator"
    )
    
    # Check required project metadata
    project = config.get("project", {})
    assert project.get("name") == "pqblocks-hybrid-cert-validator", (
        f"Expected project name 'pqblocks-hybrid-cert-validator', got {project.get('name')}"
    )
    requires_python = project.get("requires-python", "")
    assert ">=3.11" in requires_python, (
        f"Expected requires-python to include '>=3.11', got '{requires_python}'"
    )
    assert project.get("license") is not None or "license" in project.get("classifiers", []) or any(
        c.startswith("License ::") for c in project.get("classifiers", [])
    ), "License not declared in pyproject.toml"
    
    # Check build system
    build_system = config.get("build-system", {})
    assert "build-backend" in build_system, "build-system.build-backend missing"
    assert build_system.get("requires"), "build-system.requires missing"
    
    # Check src layout tool config (setuptools)
    tool = config.get("tool", {})
    setuptools = tool.get("setuptools", {})
    package_dir = setuptools.get("package-dir", {})
    assert package_dir.get("") == "src", (
        f"Expected package-dir to map '' to 'src' (src layout), got {package_dir}"
    )
