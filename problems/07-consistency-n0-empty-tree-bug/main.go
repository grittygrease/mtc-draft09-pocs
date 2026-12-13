// PoC for draft-ietf-plants-merkle-tree-certs-09 Section 4.4.3 Step 2:
// missing root_hash == HASH() check when n == 0.
//
// Exercises unmodified upstream filippo.io/torchwood and
// github.com/letsencrypt/boulder/trees/subtree alongside the patched n == 0 guard.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"filippo.io/torchwood"
	"github.com/letsencrypt/boulder/trees/subtree"
	"golang.org/x/mod/sumdb/tlog"
)

var emptyHash = tlog.Hash(sha256.Sum256(nil))

type sliceHashReader []tlog.Hash

func (r sliceHashReader) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, idx := range indexes {
		if idx < 0 || idx >= int64(len(r)) {
			return nil, fmt.Errorf("stored hash index %d out of range", idx)
		}
		out[i] = r[idx]
	}
	return out, nil
}

// patchedCheckSubtree applies the Companion PR #1 fix on top of torchwood.CheckSubtree.
func patchedCheckSubtree(p torchwood.SubtreeProof, t int64, th tlog.Hash, start, end int64, sh tlog.Hash) error {
	if err := torchwood.CheckSubtree(p, t, th, start, end, sh); err != nil {
		return err
	}
	if t == 0 && th != emptyHash {
		return fmt.Errorf("empty tree (n == 0) requires root_hash == HASH(\"\")")
	}
	return nil
}

// patchedVerifyConsistency applies the Companion PR #1 fix on top of subtree.VerifyConsistency.
func patchedVerifyConsistency(start, end, n int64, proof []tlog.Hash, nodeHash, rootHash tlog.Hash) bool {
	if !subtree.VerifyConsistency(start, end, n, proof, nodeHash, rootHash) {
		return false
	}
	if n == 0 && rootHash != emptyHash {
		return false
	}
	return true
}

type witnessState struct {
	size int64
	root tlog.Hash
}

func main() {
	var bogusRoot tlog.Hash
	for i := range bogusRoot {
		bogusRoot[i] = 0xde
	}

	// Build an honest 1-entry tree root via tlog.StoredHashes and subtree.HashSubtree.
	stored, err := tlog.StoredHashes(0, []byte("honest-mtc-entry-0"), sliceHashReader(nil))
	if err != nil {
		panic(err)
	}
	realRoot1, err := subtree.HashSubtree(0, 1, sliceHashReader(stored))
	if err != nil {
		panic(err)
	}

	passed := 0
	check := func(name string, cond bool, detail string) {
		if !cond {
			fmt.Printf("  [FAIL] %s\n         %s\n", name, detail)
			os.Exit(1)
		}
		passed++
		fmt.Printf("  [PASS] %s\n         %s\n", name, detail)
	}

	fmt.Println("================================================================================")
	fmt.Println("MTC draft-09 Sec 4.4.3 Step 2: n == 0 Missing root_hash == HASH() Check")
	fmt.Printf("  emptyHash = %s\n", hex.EncodeToString(emptyHash[:]))
	fmt.Printf("  bogusRoot = %s\n", hex.EncodeToString(bogusRoot[:]))
	fmt.Printf("  realRoot1 = %s\n", hex.EncodeToString(realRoot1[:]))
	fmt.Println("--------------------------------------------------------------------------------")

	// 1. Negative: unmodified Torchwood & Boulder accept 0xde*32 at n == 0.
	fmt.Println("\n[NEGATIVE] Unmodified upstream libraries accept bogusRoot (0xde*32) at n == 0")
	twBogusErr := torchwood.CheckSubtree(nil, 0, bogusRoot, 0, 0, emptyHash)
	boulderBogusOK := subtree.VerifyConsistency(0, 0, 0, nil, emptyHash, bogusRoot)
	check(
		"Unmodified Torchwood & Boulder accept forged root_hash at n == 0",
		twBogusErr == nil && boulderBogusOK,
		fmt.Sprintf("torchwood.CheckSubtree err=%v | boulder subtree.VerifyConsistency=%v", twBogusErr, boulderBogusOK),
	)

	// 2. Negative: when a verifier/witness delegates size == 0 directly to Sec 4.4.3
	// without an outer n == 0 guard, a buggy or compromised CA signing (0, bogusRoot)
	// (or an unauthenticated consistency caller) permanently wedges 0 -> 1 updates.
	twWit := witnessState{size: 0, root: emptyHash}
	if err := torchwood.CheckSubtree(nil, 0, bogusRoot, 0, 0, twWit.root); err == nil {
		twWit = witnessState{size: 0, root: bogusRoot}
	}
	twHonestNextErr := torchwood.CheckSubtree(nil, 1, realRoot1, 0, twWit.size, twWit.root)
	twResetErr := torchwood.CheckSubtree(nil, 0, emptyHash, 0, twWit.size, twWit.root)

	bWit := witnessState{size: 0, root: emptyHash}
	if subtree.VerifyConsistency(0, 0, 0, nil, bWit.root, bogusRoot) {
		bWit = witnessState{size: 0, root: bogusRoot}
	}
	bHonestNextOK := subtree.VerifyConsistency(0, bWit.size, 1, nil, bWit.root, realRoot1)
	bResetOK := subtree.VerifyConsistency(0, bWit.size, 0, nil, bWit.root, emptyHash)

	check(
		"Forged (0, 0xde*32) permanently wedges subsequent honest 0 -> 1 and 0 -> 0 updates",
		twWit.root == bogusRoot && twHonestNextErr != nil && twResetErr != nil &&
			bWit.root == bogusRoot && !bHonestNextOK && !bResetOK,
		fmt.Sprintf("Torchwood 0->1 err=%v (reset=%v) | Boulder 0->1=%v (reset=%v)",
			twHonestNextErr, twResetErr, bHonestNextOK, bResetOK),
	)

	// 3. Positive: patched n == 0 check rejects 0xde*32 and preserves honest 0 -> 1 advancement.
	fmt.Println("\n[POSITIVE] Patched n == 0 check (root_hash == HASH(\"\"))")
	pTwBogusErr := patchedCheckSubtree(nil, 0, bogusRoot, 0, 0, emptyHash)
	pBoulderBogusOK := patchedVerifyConsistency(0, 0, 0, nil, emptyHash, bogusRoot)
	check(
		"Patched CheckSubtree & VerifyConsistency reject 0xde*32 at n == 0",
		pTwBogusErr != nil && !pBoulderBogusOK,
		fmt.Sprintf("patchedCheckSubtree err=%v | patchedVerifyConsistency=%v", pTwBogusErr, pBoulderBogusOK),
	)

	// Patched witness keeps (0, emptyHash) and advances cleanly to (1, realRoot1).
	pTwWit := witnessState{size: 0, root: emptyHash}
	if err := patchedCheckSubtree(nil, 0, bogusRoot, 0, 0, pTwWit.root); err == nil {
		pTwWit = witnessState{size: 0, root: bogusRoot}
	}
	pTwAdvanceErr := patchedCheckSubtree(nil, 1, realRoot1, 0, pTwWit.size, pTwWit.root)

	pBWit := witnessState{size: 0, root: emptyHash}
	if patchedVerifyConsistency(0, pBWit.size, 0, nil, pBWit.root, bogusRoot) {
		pBWit = witnessState{size: 0, root: bogusRoot}
	}
	pBAdvanceOK := patchedVerifyConsistency(0, pBWit.size, 1, nil, pBWit.root, realRoot1)

	check(
		"Patched witness blocks forged n == 0 checkpoint and advances cleanly on 0 -> 1",
		pTwWit.root == emptyHash && pTwAdvanceErr == nil && pBWit.root == emptyHash && pBAdvanceOK,
		fmt.Sprintf("patched Torchwood 0->1 err=%v | patched Boulder 0->1=%v", pTwAdvanceErr, pBAdvanceOK),
	)

	// 4. Positive: patched check accepts canonical HASH("") at n == 0.
	pTwEmptyOK := patchedCheckSubtree(nil, 0, emptyHash, 0, 0, emptyHash) == nil
	pBEmptyOK := patchedVerifyConsistency(0, 0, 0, nil, emptyHash, emptyHash)
	check(
		"Patched check accepts canonical HASH(\"\") at n == 0",
		pTwEmptyOK && pBEmptyOK,
		fmt.Sprintf("patchedCheckSubtree(n=0, HASH(\"\"))=%v | patchedVerifyConsistency(n=0, HASH(\"\"))=%v",
			pTwEmptyOK, pBEmptyOK),
	)

	// 5. Positive: patched check still allows empty subtrees [0, 0) and [1, 1) inside non-empty trees n > 0.
	pTwNonEmptyTreeReal := patchedCheckSubtree(nil, 1, realRoot1, 0, 0, emptyHash) == nil
	pTwNonEmptyTreeArb := patchedCheckSubtree(nil, 1, bogusRoot, 0, 0, emptyHash) == nil
	pTwNonZeroEmptyReal := patchedCheckSubtree(nil, 1, realRoot1, 1, 1, emptyHash) == nil
	pTwNonZeroEmptyArb := patchedCheckSubtree(nil, 1, bogusRoot, 1, 1, emptyHash) == nil
	pBNonEmptyTreeReal := patchedVerifyConsistency(0, 0, 1, nil, emptyHash, realRoot1)
	pBNonEmptyTreeArb := patchedVerifyConsistency(0, 0, 1, nil, emptyHash, bogusRoot)
	pBNonZeroEmptyReal := patchedVerifyConsistency(1, 1, 1, nil, emptyHash, realRoot1)
	pBNonZeroEmptyArb := patchedVerifyConsistency(1, 1, 1, nil, emptyHash, bogusRoot)
	nonEmptySubtreeRejectsBogus := patchedCheckSubtree(nil, 1, bogusRoot, 0, 1, realRoot1) != nil &&
		!patchedVerifyConsistency(0, 1, 1, nil, realRoot1, bogusRoot)
	check(
		"Patched check still allows empty subtrees [0, 0) and [1, 1) inside non-empty trees (n > 0)",
		pTwNonEmptyTreeReal && pTwNonEmptyTreeArb && pTwNonZeroEmptyReal && pTwNonZeroEmptyArb &&
			pBNonEmptyTreeReal && pBNonEmptyTreeArb && pBNonZeroEmptyReal && pBNonZeroEmptyArb &&
			nonEmptySubtreeRejectsBogus,
		fmt.Sprintf("n=1 [0,0) Tw=%v/%v Boulder=%v/%v | [1,1) Tw=%v/%v Boulder=%v/%v | [0,1) rejects bogus=%v",
			pTwNonEmptyTreeReal, pTwNonEmptyTreeArb, pBNonEmptyTreeReal, pBNonEmptyTreeArb,
			pTwNonZeroEmptyReal, pTwNonZeroEmptyArb, pBNonZeroEmptyReal, pBNonZeroEmptyArb,
			nonEmptySubtreeRejectsBogus),
	)

	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf("ALL %d CHECKS PASSED\n", passed)
}
