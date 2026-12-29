#!/usr/bin/env bash
# Sync crates/lygos-qsb and the derivation v1 spec from an upstream repository
# checkout using `git archive` (extracts only the public PQSB crate and spec).
#
# Usage:
#   scripts/sync-lygos-qsb.sh <source-repo-path> [git-ref]
#
# Example:
#   scripts/sync-lygos-qsb.sh ../upstream-repo HEAD
#   scripts/sync-lygos-qsb.sh ../upstream-repo main

set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage: scripts/sync-lygos-qsb.sh <source-repo-path> [git-ref]

Extracts:
  - crates/lygos-qsb/
  - docs/business-logic/quantum-vault-derivation.md -> docs/derivation-v1.md
  - apps/mobile/modules/pqsb-metal/ios/{LQSBMetal.m,LQSBMetal.h,lqsb_gpu.h}
    -> crates/pqsb-recover/native/metal/ (when present in the upstream ref)

from <source-repo-path> at [git-ref] (default: HEAD), then verifies the synced
crate, Metal & Vulkan ABI version lockstep, and derivation vectors with Cargo and Python 3.
EOF
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
    usage
    exit 2
fi

SRC_REPO="$1"
GIT_REF="${2:-HEAD}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ! -d "$SRC_REPO" ]]; then
    echo "error: source repo path does not exist: $SRC_REPO" >&2
    exit 1
fi

if ! RESOLVED_SHA="$(git -C "$SRC_REPO" rev-parse --verify "${GIT_REF}^{commit}" 2>/dev/null)"; then
    echo "error: '$GIT_REF' is not a valid commit ref in $SRC_REPO" >&2
    exit 1
fi
SHORT_SHA="$(git -C "$SRC_REPO" rev-parse --short=12 "$RESOLVED_SHA")"

for required in \
    "crates/lygos-qsb/Cargo.toml" \
    "docs/business-logic/quantum-vault-derivation.md"
do
    if ! git -C "$SRC_REPO" cat-file -e "${RESOLVED_SHA}:${required}" 2>/dev/null; then
        echo "error: required path '${required}' not found at ${SHORT_SHA}" >&2
        exit 1
    fi
done

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

METAL_UPSTREAM_DIR="apps/mobile/modules/pqsb-metal/ios"
METAL_FILES=(
    "${METAL_UPSTREAM_DIR}/LQSBMetal.m"
    "${METAL_UPSTREAM_DIR}/LQSBMetal.h"
    "${METAL_UPSTREAM_DIR}/lqsb_gpu.h"
)
HAS_METAL=1
for mf in "${METAL_FILES[@]}"; do
    if ! git -C "$SRC_REPO" cat-file -e "${RESOLVED_SHA}:${mf}" 2>/dev/null; then
        HAS_METAL=0
        break
    fi
done

echo "==> Extracting crates/lygos-qsb and derivation-v1 spec at ${SHORT_SHA}..."
ARCHIVE_PATHS=(
    crates/lygos-qsb
    docs/business-logic/quantum-vault-derivation.md
)
if [[ "$HAS_METAL" -eq 1 ]]; then
    echo "==> Also extracting macOS Metal native backend (${METAL_UPSTREAM_DIR})..."
    ARCHIVE_PATHS+=("${METAL_FILES[@]}")
fi

git -C "$SRC_REPO" archive --format=tar "$RESOLVED_SHA" -- \
    "${ARCHIVE_PATHS[@]}" \
    | tar -xf - -C "$TMP_DIR"

if [[ ! -d "$TMP_DIR/crates/lygos-qsb" || ! -f "$TMP_DIR/docs/business-logic/quantum-vault-derivation.md" ]]; then
    echo "error: archive extraction did not produce expected files" >&2
    exit 1
fi

mkdir -p "$REPO_ROOT/crates" "$REPO_ROOT/docs"
rm -rf "$REPO_ROOT/crates/lygos-qsb"
mv "$TMP_DIR/crates/lygos-qsb" "$REPO_ROOT/crates/lygos-qsb"
cp "$TMP_DIR/docs/business-logic/quantum-vault-derivation.md" "$REPO_ROOT/docs/derivation-v1.md"

if [[ "$HAS_METAL" -eq 1 ]]; then
    mkdir -p "$REPO_ROOT/crates/pqsb-recover/native/metal"
    cp "$TMP_DIR/${METAL_UPSTREAM_DIR}/LQSBMetal.m" "$REPO_ROOT/crates/pqsb-recover/native/metal/LQSBMetal.m"
    cp "$TMP_DIR/${METAL_UPSTREAM_DIR}/LQSBMetal.h" "$REPO_ROOT/crates/pqsb-recover/native/metal/LQSBMetal.h"
    cp "$TMP_DIR/${METAL_UPSTREAM_DIR}/lqsb_gpu.h" "$REPO_ROOT/crates/pqsb-recover/native/metal/lqsb_gpu.h"
elif [[ -d "$REPO_ROOT/crates/pqsb-recover/native/metal" ]]; then
    echo "error: upstream ref ${SHORT_SHA} is missing ${METAL_UPSTREAM_DIR}/* while local native/metal exists; check upstream layout before syncing" >&2
    exit 1
fi

RUST_TABLE_VER="$(awk '/^pub const TABLE_VERSION: u32 = [0-9]+;$/ { sub(/.*= /, ""); sub(/;/, ""); print; exit }' "$REPO_ROOT/crates/lygos-qsb/src/gpu.rs")"
RUST_HOST_ABI="$(awk '/^pub const HOST_ABI_VERSION: u32 = [0-9]+;$/ { sub(/.*= /, ""); sub(/;/, ""); print; exit }' "$REPO_ROOT/crates/lygos-qsb/src/gpu/ffi.rs")"

if [[ -f "$REPO_ROOT/crates/pqsb-recover/native/metal/lqsb_gpu.h" ]]; then
    SHARED_HOST_ABI="$(awk '/^#define LQSB_HOST_ABI_VERSION [0-9]+u$/ { gsub(/u$/, "", $3); print $3; exit }' "$REPO_ROOT/crates/pqsb-recover/native/metal/lqsb_gpu.h")"
    if [[ -z "$RUST_HOST_ABI" || -z "$SHARED_HOST_ABI" || "$RUST_HOST_ABI" != "$SHARED_HOST_ABI" ]]; then
        echo "error: GPU host ABI mismatch: lygos-qsb HOST_ABI_VERSION=${RUST_HOST_ABI:-?} vs lqsb_gpu.h LQSB_HOST_ABI_VERSION=${SHARED_HOST_ABI:-?}" >&2
        exit 1
    fi
fi

if [[ -f "$REPO_ROOT/crates/pqsb-recover/native/metal/LQSBMetal.m" ]]; then
    METAL_ABI_VER="$(awk '/^#define LQSB_KERNEL_ABI_VERSION [0-9]+u$/ { gsub(/u$/, "", $3); print $3; exit }' "$REPO_ROOT/crates/pqsb-recover/native/metal/LQSBMetal.m")"
    if [[ -z "$RUST_TABLE_VER" || -z "$METAL_ABI_VER" || "$RUST_TABLE_VER" != "$METAL_ABI_VER" ]]; then
        echo "error: Metal kernel ABI mismatch: lygos-qsb TABLE_VERSION=${RUST_TABLE_VER:-?} vs LQSBMetal.m LQSB_KERNEL_ABI_VERSION=${METAL_ABI_VER:-?}" >&2
        exit 1
    fi
    echo "Verified Metal ABI lockstep: TABLE_VERSION=${RUST_TABLE_VER}, HOST_ABI_VERSION=${RUST_HOST_ABI}"
fi

if [[ -f "$REPO_ROOT/crates/pqsb-recover/native/vulkan/Vulkan.cpp" ]]; then
    if [[ ! -f "$REPO_ROOT/crates/lygos-qsb/vulkan/search.comp" ]]; then
        echo "error: crates/lygos-qsb/vulkan/search.comp missing while native/vulkan/Vulkan.cpp exists" >&2
        exit 1
    fi
    VULKAN_SHADER_VER="$(awk '/^const uint TABLE_VERSION = [0-9]+u;$/ { sub(/.*= /, ""); sub(/u;$/, ""); print; exit }' "$REPO_ROOT/crates/lygos-qsb/vulkan/search.comp")"
    VULKAN_HOST_VER="$(awk '/^constexpr uint32_t version = [0-9]+;$/ { sub(/.*= /, ""); sub(/;$/, ""); print; exit }' "$REPO_ROOT/crates/pqsb-recover/native/vulkan/Vulkan.cpp")"
    if [[ -z "$RUST_TABLE_VER" || -z "$VULKAN_SHADER_VER" || -z "$VULKAN_HOST_VER" || "$RUST_TABLE_VER" != "$VULKAN_SHADER_VER" || "$RUST_TABLE_VER" != "$VULKAN_HOST_VER" ]]; then
        echo "error: Vulkan ABI mismatch: lygos-qsb TABLE_VERSION=${RUST_TABLE_VER:-?} vs search.comp=${VULKAN_SHADER_VER:-?} vs Vulkan.cpp=${VULKAN_HOST_VER:-?}" >&2
        exit 1
    fi
    echo "Verified Vulkan ABI lockstep: TABLE_VERSION=${RUST_TABLE_VER}, HOST_ABI_VERSION=${RUST_HOST_ABI}"
fi

echo ""
echo "==> Checking git diff --stat..."
DIFF_STAT="$(git -C "$REPO_ROOT" diff --stat -- crates/lygos-qsb docs/derivation-v1.md crates/pqsb-recover/native/metal || true)"
if [[ -n "$DIFF_STAT" ]]; then
    echo "$DIFF_STAT"
else
    echo "(no tracked modifications; check 'git status' for untracked files)"
fi

echo ""
echo "==> Running cargo test -p lygos-qsb --test vectors..."
(cd "$REPO_ROOT" && cargo test -p lygos-qsb --test vectors)

echo ""
echo "==> Running Python reference derivation vector check..."
REPO_ROOT="$REPO_ROOT" python3 -B - <<'PY'
import hashlib
import hmac
import importlib.util
import json
import os
import sys
import types

root = os.environ["REPO_ROOT"]

# Provide the spec's secp256k1 order, fixed r, bounds(D), and level sizes so
# gen_vectors.py's independent pure-Python derivation code executes without an
# external checkout.
qsb2 = types.ModuleType("qsb2")
ecc = types.ModuleType("qsb2.ecc")
ecc.N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
pr = types.ModuleType("qsb2.predicate")
pr.r = 0x3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63
pr.bounds = lambda d: (1 << (8 * (d - 28) - 9), (1 << (8 * (d - 28) - 1)) - 1)
lf = types.ModuleType("qsb2.legacy_four")
lf.LEVELS = {124: ((56, 56, 56, 56), (4, 4, 4), 206, (30, 37, 40, 43))}
pp = types.ModuleType("qsb2.p2wsh_pins")
pp.LEVELS = {80: ((56, 59, 59, 59, 59, 59, 59, 59, 59), 79, 4)}
ls = types.ModuleType("qsb2.legacy")
sc = types.ModuleType("qsb2.script")
sc.hash160 = sc.is_strict_der = sc.strip_separators = None
tx = types.ModuleType("qsb2.tx")
tx.Input = tx.Tx = None

for name, mod in [
    ("qsb2", qsb2),
    ("qsb2.ecc", ecc),
    ("qsb2.predicate", pr),
    ("qsb2.legacy_four", lf),
    ("qsb2.p2wsh_pins", pp),
    ("qsb2.legacy", ls),
    ("qsb2.script", sc),
    ("qsb2.tx", tx),
]:
    sys.modules[name] = mod
qsb2.ecc = ecc
qsb2.predicate = pr
qsb2.legacy_four = lf
qsb2.p2wsh_pins = pp
qsb2.legacy = ls

sys.argv = ["gen_vectors.py", "."]
gen_path = os.path.join(
    root, "crates", "lygos-qsb", "tests", "vectors", "pqsb-v1", "gen", "gen_vectors.py"
)
spec = importlib.util.spec_from_file_location("gen_vectors", gen_path)
gv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gv)

v1_path = os.path.join(
    root, "crates", "lygos-qsb", "tests", "vectors", "pqsb-v1", "vectors.json"
)
with open(v1_path, encoding="utf-8") as f:
    vecs = json.load(f)

assert vecs["derivation_version"] == 1
assert len(vecs["derivation"]) == 8
for c in vecs["derivation"]:
    family, level, p = gv.LAYOUTS[c["layout"]]
    seed = bytes.fromhex(c["seed"])
    s21 = gv.slip21(seed, ["Lygos PQSB"])
    assert s21.hex() == c["slip21_key"], c["label"]
    label = gv.vault_label(c["network"], family, level, c["index"])
    assert label == c["label"], c["label"]
    vk = hmac.new(s21, label.encode(), hashlib.sha256).digest()
    assert vk.hex() == c["vault_key"], c["label"]
    if family == "legacy":
        vectors, xs, key = gv.legacy_secrets(vk, p["D"], gv.LEGACY_K, gv.LEGACY_N)
        assert [[f"{s:064x}" for s in v] for v in vectors] == c["scalars"], c["label"]
        assert [x.hex() for x in xs] == c["list"], c["label"]
        assert f"{key:064x}" == c["key"], c["label"]
        assert c["script_pubkey"] == c["script"], c["label"]
    else:
        scalars, key = gv.pins_secrets(vk, p["D"], p["n"])
        assert [[f"{s:064x}" for s in scalars]] == c["scalars"], c["label"]
        assert c["list"] == [], c["label"]
        assert f"{key:064x}" == c["key"], c["label"]
        want_spk = "0020" + hashlib.sha256(bytes.fromhex(c["script"])).hexdigest()
        assert c["script_pubkey"] == want_spk, c["label"]
    want_hash = hashlib.sha256(bytes.fromhex(c["script_pubkey"])).hexdigest()
    assert c["script_hash"] == want_hash, c["label"]

edges = vecs["edges"]
assert gv.EDGE_KEY.hex() == edges["key"]
for p in edges["predicate"]:
    assert gv.reads_as_signature(bytes.fromhex(p["c"])) == p["reads_as_signature"], p["why"]
for o in edges["openings"]:
    assert gv.opening(int(o["s"], 16)).hex() == o["sigma"]
assert gv.below_cases() == edges["below"]
assert gv.shuffle_cases() == edges["shuffle"]
assert gv.stream_end() == edges["stream_end"]
assert gv.seen_case() == edges["seen"]

tags_path = os.path.join(
    root, "crates", "lygos-qsb", "tests", "vectors", "tags113", "vectors.json"
)
with open(tags_path, encoding="utf-8") as f:
    tvecs = json.load(f)

assert len(tvecs["derivation"]) == 4
for c in tvecs["derivation"]:
    level = "80" if c["layout"] == "tags-80" else "test"
    limits = (56,) + (59,) * 7 if level == "80" else (59,) * 8
    seed = bytes.fromhex(c["seed"])
    s21 = gv.slip21(seed, ["Lygos PQSB"])
    assert s21.hex() == c["slip21_key"], c["label"]
    label = gv.vault_label(c["network"], "tags", level, c["index"])
    assert label == c["label"], c["label"]
    vk = hmac.new(s21, label.encode(), hashlib.sha256).digest()
    assert vk.hex() == c["vault_key"], c["label"]
    scalars, key = gv.pins_secrets(vk, limits, 113)
    assert [f"{s:064x}" for s in scalars] == c["scalars"], c["label"]
    assert f"{key:064x}" == c["key"], c["label"]
    want_spk = "0020" + hashlib.sha256(bytes.fromhex(c["script"])).hexdigest()
    assert c["script_pubkey"] == want_spk, c["label"]
    want_hash = hashlib.sha256(bytes.fromhex(c["script_pubkey"])).hexdigest()
    assert c["script_hash"] == want_hash, c["label"]

print(
    f"Verified {len(vecs['derivation'])} pqsb-v1 vectors, "
    f"{len(tvecs['derivation'])} tags113 vectors, and all spec edge cases."
)
PY

echo ""
echo "======================================================================"
echo "Sync summary"
echo "  Source ref : ${GIT_REF} (${RESOLVED_SHA})"
echo "  Synced     : crates/lygos-qsb/"
echo "               docs/derivation-v1.md"
if [[ "$HAS_METAL" -eq 1 ]]; then
    echo "               crates/pqsb-recover/native/metal/"
fi
echo "  Checks     : cargo test -p lygos-qsb --test vectors [PASS]"
echo "               python3 derivation vector verification [PASS]"
echo ""
echo "Next step: review 'git diff' (especially docs/derivation-v1.md) before"
echo "committing so no internal-only references are published."
echo "======================================================================"
