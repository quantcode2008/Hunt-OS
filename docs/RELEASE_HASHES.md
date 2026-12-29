# Hunt OS — Published Release Hashes & Signature Verification

All official Hunt OS release builds are **bit-identical** across clean independent builds (verified automatically in CI via `just test-repro`) and signed using RFC 8032 **Ed25519** (`tools/sign_release.py`).

---

## 1. Reproducible Reference Build Hashes (`SOURCE_DATE_EPOCH=1733270400`)

Observed across two independent clean builds (`make clean && make iso`) on `nightly-2024-11-01` (`x86_64-hunt.json` + `--remap-path-prefix`):

```text
7cfa3745be39d871f3a262f184cfa27f4ba8ca748f791540f28a2e958e5b04b5  anomaly_service.happ
759337864fa8547a29681c6115e803729ddea501c052b89cb66407ad68b2cbc7  compositor_svc.happ
739271ee38acbc9e53c50b809e29e6c84971b203eba1665147d001f7d0d2fbb2  hello_app.happ
1d42b1999aeb813b62a58467214f3115c666f8288fcb2131626fa6052ce6b3f1  hunt-os-base-no-tor.iso
65e005acefad7b17e95285549551e3ef4d7fd20d55b86ab4fd37061a9d57134a  hunt-os-usb-raw.img
d710c1ca28ff19b80eafd8ca19e550496c9e3c50d0b8ac1e220a78e34e42e6cc  hunt_kernel_stripped.elf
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
