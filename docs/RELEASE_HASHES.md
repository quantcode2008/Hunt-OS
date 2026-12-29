# Hunt OS — Published Release Hashes & Signature Verification

All official Hunt OS release builds are **bit-identical** across clean independent builds (verified automatically in CI via `just test-repro`) and signed using RFC 8032 **Ed25519** (`tools/sign_release.py`).

---

## 1. Reproducible Reference Build Hashes (`SOURCE_DATE_EPOCH=1733270400`)

Observed across two independent clean builds (`make clean && make iso`) on `nightly-2024-11-01` (`x86_64-hunt.json` + `--remap-path-prefix`):

```text
8852f1bbdbafcbfd593fb2c785700fbdde6b793afb2eb653b3fdfd5f9ced08b2  anomaly_service.happ
087e6f5705ddcb742c3c73a8beab93d1f50f157065b9fdbc6b582748bb0db06e  compositor_svc.happ
1d246f4272d406d88e636e180ba6318dafba30d1c3667feb67be831faad9560c  hello_app.happ
54564d4b3bdd7bbb837b9abe123870c8affd97fb06b62fe9cbca39429d5bbca9  hunt-os-base-no-tor.iso
747b09952c76aea22dc25d22afa5b76995dbc59d4a6f48a2a2c55b6782be8c5d  hunt-os-usb-raw.img
4744b9473acb4c86a19d419dcbc0d6691e62e4bff44d2282d9341dee8f9c2dec  hunt_kernel_stripped.elf
```

### Signed Release Key Scope
- **CI / Developer Verification Public Key** (for reproducing CI artifacts locally):
  - Algorithm: `Ed25519-RFC8032`
  - Key Scope: `ci-dev-deterministic`
  - Public Key (hex): `bee60800276d44cc1c55354ff5b45d25c9ce3992e90ea80bb71be1697ad135d3`
- **Production Offline Releases**: Generate an air-gapped release key via `python3 tools/sign_release.py keygen --out .keys/release_signing.key` and sign with `--key .keys/release_signing.key`. Never commit private `.key` files.

---

## 2. How to Verify Downloaded / Built Release Media

### Automated Verification (Ed25519 + SHA-256)
```bash
python3 tools/sign_release.py verify --release-dir target/release
```

### Manual SHA-256 Verification
```bash
(cd target/release && sha256sum -c SHA256SUMS)
```

### Reproduce Bit-for-Bit Locally
```bash
just test-repro
just test-release
```
