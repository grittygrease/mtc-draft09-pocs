# 06. `minSerial` Pruning Horizon & `rsaEncryption` Linting Loss

Covers WGLC Security Considerations Item #4 for `draft-ietf-plants-merkle-tree-certs-09` (Sections 10.3 and 12.3).

## 1. Root Causes in Draft-09, RFC 5280, RFC 3279, and RFC 5480

1. **`minSerial` pruning before `notAfter` (Sec 7.5, 8.2.1, 10.3):**
   In draft-09, `minSerial` is out-of-band relying party (RP) or root-store state that revokes older serials for up-to-date RPs and lets logs or mirrors prune entries below `minSerial`. Because standalone subtree cosignatures carry non-expiring `timestamp = 0` (Sec 6.3, 7.2 Step 12), RP certificate validation still accepts any certificate within its RFC 5280 `Validity` window (`notBefore <= now <= notAfter`) if the RP has not updated its local `minSerial` (unupdated RPs advertise either bare `caID` or an older landmark group `caID.2.log.L_old` in TLS `trust_anchors`, whereas fresh RPs advertise `caID.2.log.L`). Pruning an entry before its `notAfter` passes permanently removes it from monitors that start later or start scanning at `minSerial`, while unupdated RPs keep accepting that certificate until `notAfter`.

2. **Hashing `SubjectPublicKeyInfo` with `rsaEncryption` `NULL` parameters (Sec 5.2.1, 7.2, 12.3, RFC 3279, RFC 5480):**
   `TBSCertificateLogEntry` (Sec 5.2.1) logs the rest of `TBSCertificate` in cleartext, but splits `SubjectPublicKeyInfo` into raw DER `subjectPublicKeyAlgorithm` (`AlgorithmIdentifier`) and `subjectPublicKeyInfoHash` (`HASH(DER(SubjectPublicKeyInfo))`). This is a deliberate size trade-off (especially for post-quantum keys) under the 65,535-byte entry cap.
   - Under RFC 3279 Section 2.3.1 (and RFC 8017), `rsaEncryption` (`1.2.840.113549.1.1.1`) fixes `AlgorithmIdentifier.parameters` to `NULL` (`05 00`). Both the RSA `modulus` and `publicExponent` live inside the `RSAPublicKey` `BIT STRING`, so `subjectPublicKeyAlgorithm` is always the identical 15-byte DER sequence `30 0d 06 09 2a 86 48 86 f7 0d 01 01 01 05 00`. A monitor inspecting log entries sees an opaque digest in `subjectPublicKeyInfoHash` and cannot lint RSA key size or public exponent (a Sec 12.3 visibility trade-off rather than a wire-format defect).
   - Under RFC 5480 Section 2.1.1, elliptic curve keys (`id-ecPublicKey`, `1.2.840.10045.2.1`) place `ECParameters ::= CHOICE { namedCurve OBJECT IDENTIFIER }` directly inside `AlgorithmIdentifier.parameters`. Log entries therefore expose the curve OID (such as `secp256r1` vs. `secp384r1`) directly in `subjectPublicKeyAlgorithm`.

## 2. Step-by-Step Failures

### Failure A: Premature `minSerial` Pruning

1. At `t0`, a CA logs a 7-day certificate at `0x0001000000000000` and a 5-year certificate (`longlived.example`) at `0x0001000000000001`, gets `[0, 2)` cosigned by a witness, and issues the 5-year certificate.
2. At `t0 + 2y`, the CA appends entries `2..9` and allocates a Sec 6.4.1-compliant landmark (`expiry = t0 + 5y`). Updated RPs or root-store policy advance `minSerial` to `0x0001000000000005`, and the CA (and mirrors) prune entries `< 5`.
3. A newly started monitor scanning from `minSerial` (or scanning from index `0` against the pruned log) never observes `longlived.example`.
4. An updated RP (signaling `32473.2.2.1.1`) rejects `0x0001000000000001`, whereas an unupdated RP (`minSerial = 0x0001000000000000`, signaling `32473.2`) still accepts `longlived.example` at `t0 + 2y`.

### Failure B: RSA Parameter Blindness from `SubjectPublicKeyInfo` Hashing

1. A CA logs and issues two valid MTCs: one with a synthetic 512-bit RSA key (`e = 3`, `weak-rsa.example`) and one with a synthetic 2048-bit RSA key (`e = 65537`, `strong-rsa.example`). Synthetic DER integer and curve-point fixtures are sufficient here because Section 7.2 verifies the MTC proof rather than leaf key proof-of-possession.
2. Both entries decode from the log with byte-identical `subjectPublicKeyAlgorithm` (`300d06092a864886f70d0101010500`) and distinct 32-byte SHA-256 `subjectPublicKeyInfoHash` values.
3. A log-only monitor cannot distinguish the 512-bit / `e = 3` certificate from the 2048-bit / `e = 65537` certificate.

## 3. What `poc.py` Proves

- **Part 1 (`run_part1_minserial_pruning`):**
  - **Negative:** Confirms `longlived.example` (`0x0001000000000001`) is absent from the pruned log, invisible to late monitors, rejected by the fresh RP, and accepted by the unupdated RP at `t0 + 2y`.
  - **Positive:** Demonstrates two Sec 10.3 controls:
    1. Refusing to prune past any entry with `notAfter >= now` (while skipping `null_entry` and handling optional `[0] version`) retains `longlived.example` so monitors starting at the log's retention floor (not `new_min_serial`) still observe it. Against an untrusted CA, this requires mirroring cosigners enforcing retention and/or a `notAfter` ceiling; in tiled logs, pruning happens at tile granularity (e.g., 256-entry data tiles), so one unexpired certificate retains its entire tile until `notAfter`.
    2. Bounding issued `notAfter` strictly below the pruning horizon (7-day certificates pruned only at `t0 + 2y`) causes even permanently unupdated RPs to reject pruned entries via RFC 5280 expiration.
- **Part 2 (`run_part2_rsa_linting_loss`):**
  - **Negative:** Logs DER RSA-512 (`e = 3`) and RSA-2048 (`e = 65537`) certificates, verifies both at an RP, and proves their decoded `TBSCertificateLogEntry.subjectPublicKeyAlgorithm` TLVs are byte-identical (`SEQUENCE { OID rsaEncryption, NULL }`).
  - **Positive:** Logs `secp256r1` and `secp384r1` elliptic curve certificates and proves their `namedCurve` OIDs appear directly in `subjectPublicKeyAlgorithm`, then demonstrates out-of-band full `SubjectPublicKeyInfo` preimage linting bound to `subjectPublicKeyInfoHash` (rejecting RSA-512 / `e = 3`, non-positive moduli, and malformed DER while accepting RSA-2048 / `e = 65537`).

## 4. Run

From the repository root or from inside this directory:

```sh
python3 problems/06-minserial-pruning-and-rsa-linting/poc.py
# or, from inside this directory:
python3 poc.py
```

## 5. Matching Spec PR

- [`pr-04-cosigner-retirement-and-seccons`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-04-cosigner-retirement-and-seccons)
