# Empty-Tree Root Bypass in Section 4.4.3 Step 2

## 1. Root Cause in `draft-ietf-plants-merkle-tree-certs-09`

Section 4.4.3 defines subtree consistency verification for subtree `[start, end)` with hash `node_hash` in a tree of size `n` with root `root_hash`. Step 2 handles `start == end`:

```text
   2.  If start equals end, check the following conditions:

       *  proof is an empty array.

       *  node_hash is equal to HASH(), the hash of the empty string.

       If either condition does not hold, stop and fail the proof
       verification.  If both hold, stop and accept the proof.
```

For `n > 0`, `start == end` with an empty `proof` carries zero sibling hashes while `n >= 1` leaves sit outside `[start, end)`, so the proof cannot constrain `root_hash` (supplied by a trusted checkpoint or tree head).

For `n == 0`, however, the tree itself is the unique empty list `D[0:0]`, whose RFC 9162 Section 2.1.1 Merkle Tree Hash is uniquely `MTH({}) = HASH("")` (`e3b0c442...` for SHA-256). Because Step 1 enforces `0 <= start <= end <= n`, `n == 0` always forces `start == end == 0` and enters Step 2, which accepts any `root_hash`.

Three of four MTC implementations exhibit this same omission from Section 4.4.3 Step 2:

- **Let's Encrypt Boulder** (`trees/subtree/subtree.go`, `VerifyConsistency`, executed in `main.go`): checks only `len(proof) == 0 && nodeHash == MTH(nil)` when `start == end`.
- **FiloSottile Torchwood** (`subtree.go`, `CheckSubtree`, executed in `main.go`): checks only `len(p) != 0 || sh != emptyHash` when `start == end`; `subtree_test.go` (`TestAccumulatedSubtreeProof`) explicitly asserted `CheckSubtree(p, n, flip(th), start, end, sh) == nil` for all `0 <= n <= 130` whenever `start == end`, codifying the `n == 0` bypass in unit tests.
- **Google BoringSSL** (`pki/merkle_tree.cc`, verified by upstream source inspection outside this PoC): returns true for `start == end` without checking `root_hash == HASH("")` when `n == 0`.
- **Cloudflare `azul`** (`crates/tlog_core`, verified by upstream source inspection outside this PoC): caught the `n == 0` omission independently and enforces `n != 0 || root_hash == EMPTY_HASH`.

## 2. Attack and Failure Walkthrough

Witnesses that check checkpoint signatures first (or enforce `size == 0 => hash == HASH("")` outside Section 4.4.3, as Torchwood's `internal/witness` does via `tlog.CheckTree`) require a valid CA signature or missing outer guard to hit this path. The bypass triggers when a verifier delegates prefix consistency directly to Section 4.4.3 without an outer `n == 0` guard, or when a Section 7.4 consumer relies on Section 4.4.3 alone:

1. A push-based witness starts at `(size = 0, root = HASH(""))`.
2. A buggy or compromised CA signs a size-0 checkpoint (or an unauthenticated caller submits one) claiming `n = 0`, `root_hash = 0xde * 32`, and `proof = []`.
3. Running Section 4.4.3 Step 2 literally, the verifier checks `[0, 0)` against `(n = 0, root_hash = 0xde * 32)` with `node_hash = HASH("")`. Step 2 returns success.
4. The witness accepts and cosigns the impossible root `0xde * 32`, persisting `(size = 0, root = 0xde * 32)`.
5. Even after CA recovery, when the honest CA appends entry 0 and submits the valid `0 -> 1` checkpoint `(n = 1, root_hash = real_root_1, proof = [])`, the witness verifies `[0, 0)` using its stored `node_hash = 0xde * 32`. Because `0xde * 32 != HASH("")`, Step 2 rejects the update (and even rejects resetting to `(0, HASH(""))`), permanently wedging witness state for that log.

## 3. What This PoC Proves

`main.go` imports unmodified `filippo.io/torchwood` (`v0.11.1-0.20261206191325-7ab3d248729f`) and `github.com/letsencrypt/boulder/trees/subtree` (`v0.20261207.1-0.20261212003955-b64f0bc65508`) and verifies both sides:

- **Negative (unpatched upstream)**:
  - `torchwood.CheckSubtree(nil, 0, bogusRoot, 0, 0, emptyHash)` returns `nil` for `bogusRoot = 0xde * 32`.
  - `subtree.VerifyConsistency(0, 0, 0, nil, emptyHash, bogusRoot)` returns `true` for `bogusRoot = 0xde * 32`.
  - Persisting `(0, 0xde * 32)` wedges the subsequent honest `0 -> 1` checkpoint (and `(0, HASH(""))` reset) in both libraries.
- **Positive (patched `n == 0` check: reject if `n == 0 && root_hash != HASH("")`)**:
  - Rejects `0xde * 32` at `n == 0` in both wrappers and allows the honest `0 -> 1` transition to succeed.
  - Accepts `HASH("")` at `n == 0`.
  - Continues to accept empty subtrees `[0, 0)` and `[1, 1)` inside non-empty trees `n > 0` without constraining `root_hash`, while still rejecting forged roots for non-empty subtrees `[0, 1)`.

## 4. Command to Run

```bash
cd problems/07-consistency-n0-empty-tree-bug && go run .
```

## 5. Companion Public Fork PR Compare URLs

- Spec (`ietf-plants-wg/merkle-tree-certs`): https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-01-fix-consistency-n0
- Let's Encrypt Boulder (`letsencrypt/boulder`): https://github.com/grittygrease/boulder/compare/main...pr-01-fix-consistency-n0
- FiloSottile Torchwood (`FiloSottile/torchwood`): https://github.com/grittygrease/torchwood/compare/main...pr-01-fix-checksubtree-n0
- Google BoringSSL (`google/boringssl`): https://github.com/grittygrease/boringssl/compare/main...pr-01-fix-consistency-n0
