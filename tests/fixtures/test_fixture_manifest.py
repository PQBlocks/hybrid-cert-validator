"""Slice S8 — fixture manifest verification (spec §5 row S8)."""

import json
import hashlib
from pathlib import Path

def test_manifest_hashes():
    """Verify that MANIFEST.json sha256 hashes match the actual fixture files."""
    fixtures_dir = Path(__file__).parent
    
    # Load manifest
    manifest_path = fixtures_dir / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    
    # Verify each file exists and hash matches
    for filename, expected_hash in manifest.items():
        file_path = fixtures_dir / filename
        assert file_path.exists(), f"fixture {filename} not found"
        
        actual_hash = hashlib.sha256(file_path.read_bytes()).hexdigest()
        assert actual_hash == expected_hash, (
            f"hash mismatch for {filename}: expected {expected_hash}, "
            f"got {actual_hash}"
        )

if __name__ == "__main__":
    test_manifest_hashes()