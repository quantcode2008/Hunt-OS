#!/usr/bin/env python3
"""
Hunt OS - Signed Application (.happ) Packager & RFC 8032 Ed25519 Signer
Format (`HAPP` v2, little-endian):
  - magic[4]        = b"HAPP"
  - version[u16]    = 2
  - flags[u16]      = bit0: signed (1) / unsigned (0)
  - manifest_len[u32] = 128
  - payload_len[u32]
  - pubkey[32]
  - signature[64]   (RFC 8032 Ed25519 over manifest[0..128] || payload[0..payload_len])
Total fixed header = 112 bytes, followed by 128-byte CapabilityManifest, then ELF payload.

CapabilityManifest (128 bytes):
  - name[32]             (UTF-8 zero-padded app identifier/title)
  - cap_count[u8]
  - allow_camera[u8]
  - allow_mic[u8]
  - net_policy[u8]       (0=None, 1=Tor, 2=WireGuard)
  - max_mem_pages[u32]
  - cap_types[u8; 4]     (CapabilityType discriminants)
  - cap_rights[u16; 4]   (rights bitmask per slot)
  - icon[24]             (UTF-8 zero-padded icon asset key)
  - category[16]         (UTF-8 zero-padded launcher category)
  - entry[24]            (UTF-8 zero-padded entrypoint symbol, e.g. "_start")
  - entry_offset[u32]    (optional ELF entry offset check from 0x800000, or 0)
  - reserved[8]          (must be zero)
"""

import argparse
import hashlib
import os
import struct
import sys

# --- Pure-Python RFC 8032 Ed25519 (Curve25519 Edwards form) ---
Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493


def inv(x: int) -> int:
    return pow(x, Q - 2, Q)


D = (-121665 * inv(121666)) % Q
I = pow(2, (Q - 1) // 4, Q)


def xrecover(y: int) -> int:
    xx = (y * y - 1) * inv(D * y * y + 1) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = (x * I) % Q
    if x % 2 != 0:
        x = Q - x
    return x


By = (4 * inv(5)) % Q
Bx = xrecover(By)
B = (Bx, By)


def edwards(P, Qp):
    x1, y1 = P
    x2, y2 = Qp
    x1x2 = (x1 * x2) % Q
    y1y2 = (y1 * y2) % Q
    dx = (D * x1x2 * y1y2) % Q
    x3 = ((x1 * y2 + x2 * y1) * inv(1 + dx)) % Q
    y3 = ((y1 * y2 + x1 * x2) * inv(1 - dx)) % Q
    return (x3, y3)


def scalarmult(P, e: int):
    if e == 0:
        return (0, 1)
    Qp = scalarmult(P, e >> 1)
    Qp = edwards(Qp, Qp)
    if e & 1:
        Qp = edwards(Qp, P)
    return Qp


def encodepoint(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def hint(m: bytes) -> int:
    h = hashlib.sha512(m).digest()
    return int.from_bytes(h, "little")


def publickey(sk: bytes) -> bytes:
    h = hashlib.sha512(sk).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return encodepoint(scalarmult(B, a))


def sign(m: bytes, sk: bytes, pk: bytes) -> bytes:
    h = hashlib.sha512(sk).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    r = hint(prefix + m) % L
    R = scalarmult(B, r)
    R_enc = encodepoint(R)
    S = (r + hint(R_enc + pk + m) * a) % L
    return R_enc + S.to_bytes(32, "little")


def self_test():
    # Official RFC 8032 Section 7.1 TEST 1 (empty message)
    sk = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    expected_pk = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    expected_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    pk = publickey(sk)
    sig = sign(b"", sk, pk)
    assert pk == expected_pk, f"PK mismatch: {pk.hex()}"
    assert sig == expected_sig, f"SIG mismatch: {sig.hex()}"
    print("RFC 8032 Ed25519 self-test PASSED")


# Development test keypair (matches TRUSTED_APP_SIGNING_PUBKEY in kernel/src/app_loader.rs)
DEV_APP_SIGNING_SEED = bytes.fromhex(
    "4a6f686e48756e744f535f4465764170705369676e696e675365656432303236"
)


def build_manifest(
    name: str,
    cap_entries: list[tuple[int, int]],
    allow_camera: int = 0,
    allow_mic: int = 0,
    net_policy: int = 1,
    max_mem_pages: int = 512,
    icon: str = "terminal",
    category: str = "development",
    entry: str = "_start",
    entry_offset: int = 0,
) -> bytes:
    name_b = name.encode("utf-8")[:32].ljust(32, b"\x00")
    icon_b = icon.encode("utf-8")[:24].ljust(24, b"\x00")
    cat_b = category.encode("utf-8")[:16].ljust(16, b"\x00")
    entry_b = entry.encode("utf-8")[:24].ljust(24, b"\x00")
    cap_count = min(len(cap_entries), 4)
    types = [0, 0, 0, 0]
    rights = [0, 0, 0, 0]
    for idx in range(cap_count):
        types[idx] = cap_entries[idx][0]
        rights[idx] = cap_entries[idx][1]
    manifest = (
        name_b
        + struct.pack("<BBBBI", cap_count, allow_camera, allow_mic, net_policy, max_mem_pages)
        + struct.pack("<4B", *types)
        + struct.pack("<4H", *rights)
        + icon_b
        + cat_b
        + entry_b
        + struct.pack("<I", entry_offset)
        + (b"\x00" * 8)
    )
    assert len(manifest) == 128
    return manifest


def write_happ(out_path: str, manifest: bytes, payload: bytes, signed: bool, seed: bytes):
    pk = publickey(seed)
    flags = 1 if signed else 0
    sig = sign(manifest + payload, seed, pk) if signed else (b"\x00" * 64)
    hdr = struct.pack(
        "<4sHHII32s64s",
        b"HAPP",
        2,
        flags,
        len(manifest),
        len(payload),
        pk,
        sig,
    )
    assert len(hdr) == 112
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(hdr + manifest + payload)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--elf", help="Input stripped Ring 3 ELF binary")
    parser.add_argument("--anomaly-elf", default="", help="Optional Ring 3 anomaly detector ELF binary")
    parser.add_argument("--compositor-elf", default="", help="Optional Ring 3 framebuffer compositor ELF binary")
    parser.add_argument("--out-dir", default="target")
    parser.add_argument(
        "--key",
        default="",
        help="Path to offline-generated 32-byte hex Ed25519 seed (default: CI/dev test seed)",
    )
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if args.key:
        with open(args.key, "r", encoding="utf-8") as kf:
            seed = bytes.fromhex(kf.read().strip())
        if len(seed) != 32:
            raise ValueError("Offline signing key must contain 32 hex-encoded bytes")
    else:
        print(
            "[WARN] Using ephemeral CI/dev app-signing seed; run `python3 tools/keygen_happ.py` offline for release keys.",
            file=sys.stderr,
        )
        seed = DEV_APP_SIGNING_SEED

    pk = publickey(seed)
    print(f"TRUSTED_APP_SIGNING_PUBKEY = {[b for b in pk]}")

    with open(args.elf, "rb") as f:
        elf = f.read()

    # CapabilityType::File = 0x0B, Endpoint = 0x04, SharedSurface = 0x0C
    # rights::READ = 1<<0, WRITE = 1<<1, ALL = 0x3F
    limited_manifest = build_manifest(
        "hello_limited_app",
        cap_entries=[(0x0B, 0x03), (0x04, 0x01), (0x0C, 0x03)],
        allow_camera=0,
        allow_mic=0,
        net_policy=1,
        max_mem_pages=512,
        icon="terminal",
        category="development",
        entry="_start",
    )
    hello_manifest = build_manifest(
        "hello",
        cap_entries=[(0x0B, 0x03), (0x04, 0x01), (0x0C, 0x03)],
        allow_camera=0,
        allow_mic=0,
        net_policy=1,
        max_mem_pages=512,
        icon="fox_emblem",
        category="development",
        entry="_start",
    )
    write_happ(os.path.join(args.out_dir, "hello_app.happ"), limited_manifest, elf, signed=True, seed=seed)
    write_happ(os.path.join(args.out_dir, "hello.happ"), hello_manifest, elf, signed=True, seed=seed)
    # Compact stub payload for negative rejection test fixtures (never executed)
    stub_elf = b"\x7fELF\x02\x01\x01" + (b"\x00" * 121)
    write_happ(os.path.join(args.out_dir, "unsigned_app.happ"), hello_manifest, stub_elf, signed=False, seed=seed)

    # Signed but OVER-PRIVILEGED manifest (requests Camera=1 & IOPort + ALL rights=0x3F)
    overpriv_manifest = build_manifest(
        "rogue_camera_app",
        cap_entries=[(0x08, 0x3F)],  # CapabilityType::IOPort (0x08) + ALL rights
        allow_camera=1,
        allow_mic=1,
        net_policy=2,
        max_mem_pages=512,
        icon="security",
        category="security",
        entry="_start",
    )
    write_happ(os.path.join(args.out_dir, "overpriv_app.happ"), overpriv_manifest, stub_elf, signed=True, seed=seed)

    if args.anomaly_elf:
        with open(args.anomaly_elf, "rb") as af:
            a_elf = af.read()
        anom_manifest = build_manifest(
            "anomaly_detector_svc",
            cap_entries=[(0x04, 0x01)],  # Endpoint READ-only telemetry (cannot kill or access sensors)
            allow_camera=0,
            allow_mic=0,
            net_policy=0,
            max_mem_pages=512,
            icon="security",
            category="security",
            entry="_start",
        )
        write_happ(os.path.join(args.out_dir, "anomaly_service.happ"), anom_manifest, a_elf, signed=True, seed=seed)

    if args.compositor_elf:
        with open(args.compositor_elf, "rb") as cf:
            c_elf = cf.read()
        # Compositor holds strictly ONLY 1 PhysicalFrame capability (READ | WRITE)
        comp_manifest = build_manifest(
            "hunt_compositor_svc",
            cap_entries=[(0x02, 0x03)],
            allow_camera=0,
            allow_mic=0,
            net_policy=0,
            max_mem_pages=512,
            icon="shield",
            category="system",
            entry="_start",
        )
        write_happ(os.path.join(args.out_dir, "compositor_svc.happ"), comp_manifest, c_elf, signed=True, seed=seed)

    print(f"Packaged .happ bundles cleanly into {args.out_dir}/")


if __name__ == "__main__":
    main()
