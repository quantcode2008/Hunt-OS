#!/usr/bin/env bash
# ============================================================================
# Hunt OS - Prepared Offline Crate Vendoring & Supply-Chain Gate
# NOTE: Prepared for execution when outbound network access is enabled.
#
# Enforces:
#   1) Resolves rustls, rustls-webpki, arti-client (onion-service-client),
#      tokio, png, jpeg-decoder, and gif with exact versions pinned in Cargo.lock.
#   2) Rejects any dependency release younger than 14 days (crates.io metadata).
#   3) Vendors all sources into `.cargo-cache/vendor`.
#   4) Records deterministic SHA-256 checksums in `docs/VENDOR_HASHES.md`.
#   5) `--verify` re-hashes every vendored crate and FAILS if any differs.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENDOR_DIR="${REPO_ROOT}/.cargo-cache/vendor"
STAGE_DIR="${REPO_ROOT}/.cargo-cache/vendor_stage"
HASHES_DOC="${REPO_ROOT}/docs/VENDOR_HASHES.md"
MIN_AGE_DAYS=14

verify_only() {
    if [[ ! -d "${VENDOR_DIR}" || ! -f "${HASHES_DOC}" ]]; then
        echo "FAIL: Vendored directory or docs/VENDOR_HASHES.md missing. Run without --verify when online first." >&2
        return 1
    fi
    python3 - "${VENDOR_DIR}" "${HASHES_DOC}" << 'PY'
import hashlib, pathlib, re, sys

vdir = pathlib.Path(sys.argv[1])
doc = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
expected = {}
for m in re.finditer(r"^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([0-9a-f]{64})`\s*\|\s*([^|]+)\|", doc, re.M):
    expected[f"{m.group(1)}-{m.group(2)}"] = m.group(3)

if not expected:
    raise SystemExit("FAIL: No recorded crate SHA-256 entries found in docs/VENDOR_HASHES.md")

def hash_crate_dir(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    for p in sorted(path.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(path)).encode("utf-8")
            h.update(rel + b"\0")
            h.update(p.read_bytes())
    return h.hexdigest()

for key, exp_sha in sorted(expected.items()):
    cpath = vdir / key
    if not cpath.is_dir():
        raise SystemExit(f"FAIL: Missing vendored crate directory: {cpath}")
    got = hash_crate_dir(cpath)
    if got != exp_sha:
        raise SystemExit(f"FAIL: Checksum mismatch for {key}: got {got}, expected {exp_sha}")

print(f"[VENDOR-VERIFY] Verified SHA-256 checksums for all {len(expected)} vendored crates.")
PY
}

if [[ "${1:-}" == "--verify" ]]; then
    verify_only
    exit $?
fi

echo "==> Creating staging manifest for Tor Browser dependency resolution..."
mkdir -p "${STAGE_DIR}/src"
cat > "${STAGE_DIR}/Cargo.toml" << 'TOML'
[package]
name = "hunt_browser_vendor_stage"
version = "0.1.0"
edition = "2021"

[dependencies]
rustls = { version = "0.23", default-features = false, features = ["ring", "tls12"] }
rustls-webpki = { version = "0.102", default-features = false, features = ["ring"] }
arti-client = { version = "0.24", features = ["onion-service-client", "tokio"] }
tokio = { version = "1", features = ["rt", "net", "time", "io-util", "sync"] }
png = "0.17"
jpeg-decoder = "0.3"
gif = "0.13"
TOML
echo "pub fn _stage_anchor() {}" > "${STAGE_DIR}/src/lib.rs"

echo "==> Generating pinned Cargo.lock & vendoring crates..."
(cd "${STAGE_DIR}" && CARGO_HOME="${REPO_ROOT}/.cargo-cache" cargo generate-lockfile)
(cd "${STAGE_DIR}" && CARGO_HOME="${REPO_ROOT}/.cargo-cache" cargo vendor --locked "${VENDOR_DIR}")

echo "==> Verifying 14-day minimum release age & writing docs/VENDOR_HASHES.md..."
python3 - "${STAGE_DIR}/Cargo.lock" "${VENDOR_DIR}" "${HASHES_DOC}" "${MIN_AGE_DAYS}" << 'PY'
import datetime, hashlib, json, pathlib, sys, urllib.request

lock_path = pathlib.Path(sys.argv[1])
vdir = pathlib.Path(sys.argv[2])
out_doc = pathlib.Path(sys.argv[3])
min_age = int(sys.argv[4])
now = datetime.datetime.now(datetime.timezone.utc)

# Parse exact name/version pairs from Cargo.lock
text = lock_path.read_text(encoding="utf-8")
pkgs = []
cur_name = cur_ver = None
for line in text.splitlines():
    s = line.strip()
    if s == "[[package]]":
        if cur_name and cur_ver:
            pkgs.append((cur_name, cur_ver))
        cur_name = cur_ver = None
    elif s.startswith("name = "):
        cur_name = s.split('"', 2)[1]
    elif s.startswith("version = "):
        cur_ver = s.split('"', 2)[1]
if cur_name and cur_ver:
    pkgs.append((cur_name, cur_ver))

def hash_crate_dir(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    for p in sorted(path.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(path)).encode("utf-8") + b"\0")
            h.update(p.read_bytes())
    return h.hexdigest()

rows = []
for name, ver in sorted(set(pkgs)):
    cdir = vdir / f"{name}-{ver}"
    if not cdir.is_dir():
        cdir = vdir / name
    if not cdir.is_dir():
        continue
    url = f"https://crates.io/api/v1/crates/{name}/{ver}"
    req = urllib.request.Request(url, headers={"User-Agent": "hunt-os-vendor-audit/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        meta = json.loads(r.read().decode("utf-8"))
    created_raw = meta["version"]["created_at"]
    created = datetime.datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
    age_days = (now - created).days
    if age_days < min_age:
        raise SystemExit(f"FAIL: Crate {name} {ver} is only {age_days} days old (< {min_age} days minimum)!")
    sha = hash_crate_dir(cdir)
    rows.append((name, ver, sha, created_raw))

lines = [
    "# Hunt OS Vendored Browser Crate Checksums",
    "",
    f"Minimum crate age policy: **>= {min_age} days** (`tools/vendor_browser_deps.sh --verify`).",
    "",
    "| Crate | Version | Tree SHA-256 | Published At |",
    "|---|---|---|---|",
]
for name, ver, sha, ts in rows:
    lines.append(f"| `{name}` | `{ver}` | `{sha}` | {ts} |")
out_doc.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"[VENDOR-PLAN] Recorded {len(rows)} crates (>= {min_age}d old) into {out_doc}")
PY

verify_only
