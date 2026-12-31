#!/usr/bin/env python3
"""
Hunt OS - External Disk `.happ` Container Packager (`HNTHAPP2`)
Packages signed Ring 3 `.happ` bundles (including >2 MiB extended-arena apps)
plus a negative 1-byte tampered test bundle onto an ATA PIO raw disk image (`target/apps_disk.img`).
"""

import argparse
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import sign_happ  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True, help="Input stripped Ring 3 ELF binary")
    ap.add_argument("--name", default="prereq_probe")
    ap.add_argument("--browser-elf", default="", help="Optional signed tor_browser ELF binary")
    ap.add_argument("--max-pages", type=int, default=2048)
    ap.add_argument("--out-happ", default="target/prereq_probe.happ")
    ap.add_argument("--out-browser-happ", default="target/tor_browser.happ")
    ap.add_argument("--out-disk", default="target/apps_disk.img")
    args = ap.parse_args()

    with open(args.elf, "rb") as f:
        elf = f.read()

    seed = sign_happ.DEV_APP_SIGNING_SEED
    # Network (0x0A, R|W), File (0x0B, R|W), Endpoint (0x04, R)
    manifest = sign_happ.build_manifest(
        args.name,
        cap_entries=[(0x0A, 0x03), (0x0B, 0x03), (0x04, 0x01)],
        allow_camera=0,
        allow_mic=0,
        net_policy=1,  # Tor isolation
        max_mem_pages=args.max_pages,
        icon="security",
        category="network",
        entry="_start",
    )
    sign_happ.write_happ(args.out_happ, manifest, elf, signed=True, seed=seed)
    with open(args.out_happ, "rb") as f:
        good_bundle = f.read()

    # Negative fixture: 1-byte flipped inside payload to prove ATA disk Ed25519 verification fails closed
    bad_bundle = bytearray(good_bundle)
    bad_bundle[-1] ^= 0x01

    entries = [
        (args.name, good_bundle),
        ("tampered_probe", bytes(bad_bundle)),
    ]

    if args.browser_elf:
        with open(args.browser_elf, "rb") as bf:
            b_elf = bf.read()
        b_manifest = sign_happ.build_manifest(
            "tor-browser",
            cap_entries=[(0x0A, 0x03), (0x0B, 0x03), (0x04, 0x01)],
            allow_camera=0,
            allow_mic=0,
            net_policy=1,
            max_mem_pages=args.max_pages,
            icon="tor_browser",
            category="network",
            entry="_start",
        )
        sign_happ.write_happ(args.out_browser_happ, b_manifest, b_elf, signed=True, seed=seed)
        with open(args.out_browser_happ, "rb") as bf:
            entries.append(("tor-browser", bf.read()))

    toc = bytearray(512)
    toc[0:8] = b"HNTHAPP2"
    struct.pack_into("<I", toc, 8, len(entries))

    data_chunks = bytearray()
    cur_lba = 1
    for idx, (ename, blob) in enumerate(entries):
        sectors = (len(blob) + 511) // 512
        padded = blob + b"\x00" * (sectors * 512 - len(blob))
        off = 16 + idx * 64
        name_b = ename.encode("utf-8")[:32].ljust(32, b"\x00")
        toc[off : off + 32] = name_b
        struct.pack_into("<III", toc, off + 32, cur_lba, sectors, len(blob))
        data_chunks.extend(padded)
        cur_lba += sectors

    disk = bytes(toc) + bytes(data_chunks)
    # Pad at least to 128 KiB so ATA PIO geometries handle cleanly
    if len(disk) < 131072:
        disk += b"\x00" * (131072 - len(disk))

    os.makedirs(os.path.dirname(args.out_disk) or ".", exist_ok=True)
    with open(args.out_disk, "wb") as df:
        df.write(disk)
    print(f"Packed {len(entries)} HNTHAPP2 bundles ({len(good_bundle)}B signed ELF bundle) -> {args.out_disk}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
