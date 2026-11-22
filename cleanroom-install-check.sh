#!/bin/sh
set -eu

PKG_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
FACTORY_PY=${FACTORY_PY:-/home/hunt/.hermes/factory-env/bin/python}
TMPDIR_CLEAN=$(mktemp -d "${TMPDIR:-/tmp}/cleanroom-check-hcv.XXXXXX")
trap 'rm -rf "$TMPDIR_CLEAN"' EXIT HUP INT TERM

echo "cleanroom: package root: $PKG_ROOT"
echo "cleanroom: interpreter: $FACTORY_PY"

echo "cleanroom: step 1/5 build wheel"
"$FACTORY_PY" -m build --wheel --no-isolation --outdir "$TMPDIR_CLEAN/dist" "$PKG_ROOT"

WHEEL=$(ls "$TMPDIR_CLEAN"/dist/*.whl)
echo "cleanroom: wheel: $WHEEL"

echo "cleanroom: step 2/5 create fresh venv"
"$FACTORY_PY" -m venv "$TMPDIR_CLEAN/venv"
VENV_PY="$TMPDIR_CLEAN/venv/bin/python"
VENV_SITE=$("$VENV_PY" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')

echo "cleanroom: step 3/5 install wheel"
"$VENV_PY" -m pip install --no-index --no-deps --ignore-installed "$WHEEL"

FACTORY_SITE=$("$FACTORY_PY" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
printf '%s\n' "$FACTORY_SITE" > "$VENV_SITE/dependencies.pth"

echo "cleanroom: step 4/5 import installed package"
"$VENV_PY" - << 'PY'
import pqblocks.hybrid_cert_validator as m
from pqblocks.hybrid_cert_validator import HybridCertValidator, CompositePolicy
from pqblocks.hybrid_cert_validator.cli import main
from pqblocks.hybrid_cert_validator.batch import validate_batch
print("cleanroom: import ok", m.__version__)
PY

echo "cleanroom: step 5/5 console script"
SCRIPT="$TMPDIR_CLEAN/venv/bin/pqblocks-hybrid-cert-validate"
[ -f "$SCRIPT" ] || { echo "cleanroom: FAIL console script missing" >&2; exit 1; }
"$SCRIPT" --help > "$TMPDIR_CLEAN/help.txt"
grep -q -- '--policy' "$TMPDIR_CLEAN/help.txt"
echo "cleanroom: console script --help ok (--policy verified)"

echo "cleanroom: PASS"
