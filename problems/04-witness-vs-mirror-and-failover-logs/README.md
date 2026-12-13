# Witness vs. Mirror Cosigners, Withheld Checkpoints, and Failover Logs

Covers WGLC Security Considerations #1 for `draft-ietf-plants-merkle-tree-certs-09` (Sections 5.1, 5.2.1, 5.3.2, 5.5, 7.2, 7.3, 7.5, 10.2, 12.2, 12.2.2, and 12.5).

## Draft-09 and RFC 9162 Root Causes

1. **Consistency-only witnesses never fetch or hash log entries (Sec 7.3, 12.2, 12.5).** Push witnesses provide low-latency signing with minimal state by verifying only interior `HASH(0x01 || left || right)` consistency proofs (`0` to `size`, and `[start, end)` to `[0, size)`). Because they never download or hash `MTCLogEntry` payloads, they cannot provide independent entry availability or bound tree padding. By contrast, a mirroring cosigner (whether pulled or pushed) does not interpret X.509 certificate contents either (Sec 12.5), yet rejects withheld entries and constrains haystacks through entry authentication, leaf hashing, and framing checks (paired with serving and retention policy).
2. **Optional independent checkpoint publication hides split views (Sec 5.3.2, 10.2, 12.2).** Section 5.3.2 makes generating timestamped checkpoints (`CosignedSubtree` with `timestamp != 0`) `MAY` and omits any requirement that cosigners publish or serve checkpoints independently of the CA. Under a non-intersecting quorum (`1-of-2`) or disjoint RP policies (Sec 10.2), a CA can embed a witness's `[start, end)` `timestamp = 0` subtree signature in a dark-fork certificate while withholding that witness's timestamped checkpoint from monitors.
3. **Unrestricted `null_entry` padding enables `2^46`-leaf haystacks (Sec 5.2.1, 5.4).** `null_entry` leaves (`0x00000000`) carry no certificate payload and have no rate or density limit. Since `index` is a 48-bit integer (`0..2^48 - 1`), a `2^46`-leaf uniform `null_entry` tree around one target leaf requires only 46 interior SHA-256 hashes (1,472 bytes) to prove to a consistency-only witness.
4. **Serial numbers pack `log_number` in the top 16 bits (Sec 5.1, 5.5, 7.2, 12.2.2).** Every MTC certificate serial is `(log_number << 48) | index`, where `log_number` is `1..65535`. In Section 5.5, `mtcMaxSerial` (`2^64 - 1`) is the ASN.1 upper bound, not a `DEFAULT`; `maxSerial` is mandatory and Sections 7.5 and 12.2.2 say `SHOULD` bound it. When an RP keeps an unbounded `maxSerial = 2^64 - 1` (`maxSerial >> 48 == 65535`) and a witness cosigns arbitrary log numbers under `caID` without per-log activation limits, every failover log up to `65535` is accepted before any monitor discovers the log.

## Attacks and Failures Step by Step

### 1. Split-View Under a Non-Publishing Witness
1. A malicious CA creates two conflicting Log 1 trees at size 1: an honest public fork (`public.example`) and a shadow fork (`dark-victim.example`).
2. The CA pushes the public checkpoint to Witness A (which publishes its checkpoint) and pushes the shadow checkpoint to non-publishing Witness B.
3. Witness B verifies consistency from empty tree `0` to `1`, signs its timestamped checkpoint (`timestamp != 0`), also signs the `[0, 1)` subtree with `timestamp = 0`, and returns the signatures to the CA without publishing its checkpoint independently.
4. The CA embeds its signature plus Witness B's `timestamp = 0` subtree cosignature in `dark-victim.example`, while withholding Witness B's timestamped checkpoint. A Relying Party with a `1-of-2` quorum over `{Witness A, Witness B}` accepts the dark certificate.
5. A monitor polling the CA's public log and Witness A observes one root hash and only `public.example`.

### 2. Withheld Entries and `2^46`-Leaf `null_entry` Haystack
1. **Withheld entry:** The CA appends unrevoked entry `1` (`withheld.example`), pushes `[0, 2)` and `[1, 2)` consistency proofs to a consistency-only witness, collects the `[1, 2)` cosignature, and withholds entry `1` from public log endpoints (`get_entry(1)` returns `None`). The Relying Party accepts `withheld.example` immediately. A monitor scanning above `minSerial` detects an unrevoked index gap at `(1, 1)` (Sec 7.5, 12.2), yet sees only an opaque missing index and never learns `withheld.example`.
2. **`2^46`-leaf haystack & binary-search pruning limits:** The CA constructs a `2^46`-leaf tree (`70,368,744,177,664` leaves) containing `2^46 - 1` `null_entry` leaves and one hidden certificate (`haystack-victim.example`) at secret index `0x2a7f19c34d81` using 46 precomputed level hashes and 46 per-tree SHA-256 calls. The consistency-only witness verifies the 46-hash (`1,472`-byte) proof in `O(46)` hashes (~1-2 ms on test hardware) and cosigns `[k, k+1)`. The Relying Party accepts the standalone certificate (0-byte inclusion proof). While that jump exposes CA misbehavior, sequential monitors cannot download 70 trillion entries (~281 TB even at 4 B/leaf) to learn which domain was targeted; and although a smart monitor can binary-search identical `null_entry` subtrees in 46 interior-tile queries when interior tiles are honestly served, withholding interior tiles or varying padding hashes breaks binary-search pruning.

### 3. Unchecked Failover Log `42000` Under Unbounded `maxSerial = 2^64 - 1`
1. An honest CA operates active logs `1..10`, a monitor polls sequential logs `1..10`, and Witness A cosigns arbitrary log numbers under `caID` without per-log activation limits.
2. An attacker with a stolen CA key (or a rogue CA) activates Log `42000` (`serial = (42000 << 48) | 0`), pushes `[0, 1)` to Witness A, and obtains a cosignature for `log42000.example`.
3. Because the Relying Party leaves `maxSerial = 2^64 - 1` (`maxSerial >> 48 == 65535`), it accepts `log42000.example`.
4. The monitor polling logs `1..10` never queries Log `42000`. Note the operational trade-off: polling 65,535 HTTP log endpoints per CA is expensive unless `maxSerial` is bounded or failover logs are discovered via active cosigner/witness feeds, whereas tightening `maxSerial` at the RP trades away instant CA emergency failover until RPs receive a trust-anchor update.

## What `poc.py` Proves

| Case | Negative Attack | Positive Fix |
| :--- | :--- | :--- |
| **1. Non-publishing witness split-view** | `1-of-2` RP accepts `dark-victim.example`; monitor polling CA + Witness A sees 1 root and misses the fork. | Independent Witness B checkpoint publication exposes 2 conflicting roots immediately. |
| **2a. Withheld log entry** | Consistency-only witness cosigns `[1, 2)` and RP accepts `withheld.example` immediately; monitor detects an opaque gap `(1, 1)` without learning `withheld.example`. | `LocalPullMirror` sequentially pulls and hashes canonical entries before signing, rejecting missing entry `1` (`canonical log missing entry 1`), and mirror-backed RP rejects the cert. |
| **2b. `2^46` haystack & pruning limits** | Consistency-only witness signs `[k, k+1)` from a `1,472`-byte proof in `O(46)` hashes; RP accepts `haystack-victim.example`; binary-search pruning succeeds in 46 queries only on honest interior tiles + identical padding and fails on withheld interior tiles (~281.47 TB sequential floor) or varied padding (0 prunable branches). | Mirroring cosigner refuses to sign unserved subtrees (`exceeds mirrored canonical size 0`), constraining log bloat by mirror capacity. |
| **3. Failover Log `42000`** | RP with unbounded `maxSerial = 2^64 - 1` accepts `log42000.example` (with Witness A cosigning arbitrary logs); monitor scanning `1..10` misses it. | Bounding `maxSerial` to `(11 << 48) - 1` rejects Log `42000` at the RP; `LocalPullMirror` configured for logs `1..10` refuses to sign Log `42000`; full-range polling through `maxSerial >> 48` detects it in memory. |

## Run

From the repository root:

```bash
python3 problems/04-witness-vs-mirror-and-failover-logs/poc.py
```

Or from inside this problem directory:

```bash
python3 poc.py
```

## Related Fork PR Branch

- [`pr-04-cosigner-retirement-and-seccons`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-04-cosigner-retirement-and-seccons)
