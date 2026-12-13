package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"os"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"golang.org/x/mod/sumdb/tlog"

	bcosigned "real_ca_pocs/boulder_cosigned"
	bentry "real_ca_pocs/boulder_entry"
	bproof "real_ca_pocs/boulder_proof"
	bsubtree "real_ca_pocs/boulder_subtree"
	tw "real_ca_pocs/torchwood_subtree"
	wgdemo "real_ca_pocs/wg_demo"
)

var passed, failed int

func check(name string, cond bool, detail string) {
	if cond {
		passed++
		fmt.Printf("[PASS] %-66s | %s\n", name, detail)
	} else {
		failed++
		fmt.Printf("[FAIL] %-66s | %s\n", name, detail)
	}
}

func mustParseID(s string) wgdemo.TrustAnchorID {
	id, ok := wgdemo.TrustAnchorIDFromString(s)
	if !ok {
		panic("bad TAI: " + s)
	}
	return id
}

func makeEd25519Cosigner(id wgdemo.TrustAnchorID) (*wgdemo.Cosigner, []byte) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	c, err := wgdemo.NewCosignerFromConfig(wgdemo.VersionPlants07, &wgdemo.CosignerConfig{
		CosignerID:         id,
		SignatureAlgorithm: wgdemo.SignatureAlgorithmEd25519,
		PrivateKey:         pkcs8,
	})
	if err != nil {
		panic(err)
	}
	return c, spki
}

func main() {
	fmt.Println("=== Real Open-Source MTC Demo CA & Library Conformance Suite (Positive + Negative) ===")
	now := time.Unix(1796000000, 0).UTC()
	emptyHash := tlog.Hash(sha256.Sum256(nil))
	var bogusRoot tlog.Hash
	for i := range bogusRoot {
		bogusRoot[i] = 0xde
	}

	// =========================================================================
	// SUITE 1: Let's Encrypt Boulder (unmodified subtree, proof, entry, cosigned)
	// =========================================================================
	fmt.Println("\n--- Suite 1: Let's Encrypt Boulder (Unmodified Upstream Go Packages) ---")

	// 1.1: subtree.VerifyConsistency — POSITIVE (valid tree & tampered n=1) vs NEGATIVE (n=0 bogus root bug)
	leaves := make([]tlog.Hash, 8)
	for i := range leaves {
		leaves[i] = tlog.RecordHash([]byte(fmt.Sprintf("boulder-leaf-%d", i)))
	}
	// Compute root for n=1 and verify tampered root is rejected (POSITIVE)
	tamperedN1 := bsubtree.VerifyConsistency(0, 1, 1, nil, leaves[0], bogusRoot)
	validN1 := bsubtree.VerifyConsistency(0, 1, 1, nil, leaves[0], leaves[0])
	check("Boulder POS: VerifyConsistency(0,1,1) rejects bad root / accepts good", validN1 && !tamperedN1,
		fmt.Sprintf("good=%v, tampered=%v", validN1, tamperedN1))

	// NEGATIVE (WGLC #4): Sec 4.4.3 Step 2 bug accepts arbitrary bogus root_hash when n=0
	boulderN0Bug := bsubtree.VerifyConsistency(0, 0, 0, nil, emptyHash, bogusRoot)
	check("Boulder NEG [WGLC #4]: VerifyConsistency(0,0,0) accepts 0xde*32 root", boulderN0Bug,
		fmt.Sprintf("accepted=%v (expected bug)", boulderN0Bug))

	// 1.2: proof.UnmarshalMTCProof — POSITIVE (canonical + rejects misordered sigs) vs NEGATIVE (skips extension order/TLV)
	canonProof := &bproof.MTCProof{
		Start: 0,
		End:   1,
		Signatures: []*bproof.Cosignature{
			{CosignerID: []byte{0x01}, Signature: []byte{0xaa, 0xbb}},
			{CosignerID: []byte{0x02}, Signature: []byte{0xcc, 0xdd}},
		},
	}
	canonWire, err := canonProof.Marshal()
	if err != nil {
		panic(err)
	}
	rtProof, err := bproof.UnmarshalMTCProof(canonWire)
	check("Boulder POS: UnmarshalMTCProof canonical round-trip", err == nil && len(rtProof.Signatures) == 2,
		fmt.Sprintf("err=%v, sigs=%d", err, len(rtProof.Signatures)))

	// Unordered/duplicate extensions in MTCProof (0xF002, 0xF001, 0xF001)
	var badExts []byte
	badExts = binary.BigEndian.AppendUint16(badExts, 0xF002)
	badExts = binary.BigEndian.AppendUint16(badExts, 1)
	badExts = append(badExts, 0xAA)
	badExts = binary.BigEndian.AppendUint16(badExts, 0xF001)
	badExts = binary.BigEndian.AppendUint16(badExts, 1)
	badExts = append(badExts, 0xBB)
	badExts = binary.BigEndian.AppendUint16(badExts, 0xF001)
	badExts = binary.BigEndian.AppendUint16(badExts, 1)
	badExts = append(badExts, 0xCC)

	var badExtProof []byte
	badExtProof = binary.BigEndian.AppendUint16(badExtProof, uint16(len(badExts)))
	badExtProof = append(badExtProof, badExts...)
	badExtProof = append(badExtProof, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1) // start=0, end=1
	badExtProof = binary.BigEndian.AppendUint16(badExtProof, 0)           // inclusion_proof_len=0
	badExtProof = append(badExtProof, 0, 0, 0)                            // signatures_len=0
	parsedBadExt, errBadExt := bproof.UnmarshalMTCProof(badExtProof)
	check("Boulder NEG [WGLC #5]: UnmarshalMTCProof accepts unordered+dup exts", errBadExt == nil && len(parsedBadExt.Extensions) == len(badExts),
		fmt.Sprintf("err=%v, extBytes=%d", errBadExt, len(parsedBadExt.Extensions)))

	// Misordered signatures ARE rejected by Boulder (POSITIVE)
	var badSigProof []byte
	badSigProof = binary.BigEndian.AppendUint16(badSigProof, 0)
	badSigProof = append(badSigProof, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
	badSigProof = binary.BigEndian.AppendUint16(badSigProof, 0)
	sigsPayload := []byte{1, 0x02, 0, 1, 0xAA, 1, 0x01, 0, 1, 0xBB} // 0x02 before 0x01!
	badSigProof = append(badSigProof, 0, 0, byte(len(sigsPayload)))
	badSigProof = append(badSigProof, sigsPayload...)
	_, errBadSigOrder := bproof.UnmarshalMTCProof(badSigProof)
	check("Boulder POS: UnmarshalMTCProof rejects misordered cosigner_ids", errBadSigOrder != nil,
		fmt.Sprintf("err=%v", errBadSigOrder))

	// 1.3: entry.UnmarshalMTCLE — POSITIVE (canonical null_entry & rejects null body) vs NEGATIVE (null_entry w/ 4KB exts & >65535B entry)
	_, errCanonNull := bentry.UnmarshalMTCLE([]byte{0x00, 0x00, 0x00, 0x00})
	_, errNonEmptyNullBody := bentry.UnmarshalMTCLE([]byte{0x00, 0x00, 0x00, 0x00, 0xFF})
	check("Boulder POS: UnmarshalMTCLE accepts canonical null_entry & rejects body", errCanonNull == nil && errNonEmptyNullBody != nil,
		fmt.Sprintf("canonErr=%v, bodyErr=%v", errCanonNull, errNonEmptyNullBody))

	// NEGATIVE (WGLC Nit 1): null_entry carrying 4096 bytes of opaque extensions is ACCEPTED!
	nullWithExts := make([]byte, 0, 2+4+4096+2)
	nullWithExts = binary.BigEndian.AppendUint16(nullWithExts, 4+4096)
	nullWithExts = binary.BigEndian.AppendUint16(nullWithExts, 0xF000)
	nullWithExts = binary.BigEndian.AppendUint16(nullWithExts, 4096)
	nullWithExts = append(nullWithExts, make([]byte, 4096)...)
	nullWithExts = binary.BigEndian.AppendUint16(nullWithExts, 0) // type = null_entry
	_, errNullExts := bentry.UnmarshalMTCLE(nullWithExts)
	check("Boulder NEG [WGLC Nit 1]: UnmarshalMTCLE accepts 4KB-ext null_entry", errNullExts == nil,
		fmt.Sprintf("err=%v, totalBytes=%d", errNullExts, len(nullWithExts)))

	// NEGATIVE (WGLC #5): >65535-byte tbs_cert_entry is ACCEPTED by UnmarshalMTCLE!
	oversizeEntry := make([]byte, 66000)
	binary.BigEndian.PutUint16(oversizeEntry[0:2], 0) // empty extensions
	binary.BigEndian.PutUint16(oversizeEntry[2:4], 1) // type = tbs_cert_entry
	_, errOversizeEntry := bentry.UnmarshalMTCLE(oversizeEntry)
	check("Boulder NEG [WGLC #5]: UnmarshalMTCLE accepts 66000B (>65535) entry", errOversizeEntry == nil,
		fmt.Sprintf("err=%v, totalBytes=%d", errOversizeEntry, len(oversizeEntry)))

	// 1.4: cosigned.Subtree.Marshal — POSITIVE (timestamp=0 on [4,8)) vs NEGATIVE (timestamp>0 forbidden on [4,8))
	stZeroTS := &bcosigned.Subtree{
		CosignerName: "oid/1.3.6.1.4.1.32473.1",
		Timestamp:    0,
		LogOrigin:    "oid/1.3.6.1.4.1.32473.1.0.1",
		Start:        4,
		End:          8,
		SubtreeHash:  emptyHash,
	}
	_, errSTZero := stZeroTS.Marshal()
	stNonZeroTS := *stZeroTS
	stNonZeroTS.Timestamp = uint64(now.Unix())
	_, errSTNonZero := stNonZeroTS.Marshal()
	check("Boulder POS/NEG [WGLC #1]: cosigned.Subtree blocks timestamp>0 on [4,8)", errSTZero == nil && errSTNonZero != nil,
		fmt.Sprintf("ts=0 err=%v | ts>0 err=%v", errSTZero, errSTNonZero))

	// =========================================================================
	// SUITE 2: FiloSottile Torchwood (unmodified torchwood/subtree.go)
	// =========================================================================
	fmt.Println("\n--- Suite 2: FiloSottile Torchwood (Unmodified Upstream subtree.go) ---")
	twTamperedN1 := tw.CheckSubtree(nil, 1, bogusRoot, 0, 1, leaves[0])
	twValidN1 := tw.CheckSubtree(nil, 1, leaves[0], 0, 1, leaves[0])
	check("Torchwood POS: CheckSubtree(n=1) rejects bogus root / accepts good", twValidN1 == nil && twTamperedN1 != nil,
		fmt.Sprintf("goodErr=%v, badErr=%v", twValidN1, twTamperedN1))

	twN0Bug := tw.CheckSubtree(nil, 0, bogusRoot, 0, 0, emptyHash)
	check("Torchwood NEG [WGLC #4]: CheckSubtree(n=0) accepts 0xde*32 root", twN0Bug == nil,
		fmt.Sprintf("err=%v (ACCEPTED=%v)", twN0Bug, twN0Bug == nil))

	// =========================================================================
	// SUITE 3: Official IETF WG Demo CA & Verifier (merkle-tree-certs/demo)
	// =========================================================================
	fmt.Println("\n--- Suite 3: Official IETF WG Demo CA & Verifier (VersionPlants07 / -09) ---")

	caID := mustParseID("32473.100")
	w1ID := mustParseID("32473.101")
	w2ID := mustParseID("32473.102")
	caCosigner, _ := makeEd25519Cosigner(caID)
	w1Cosigner, w1SPKI := makeEd25519Cosigner(w1ID)
	_, w2SPKI := makeEd25519Cosigner(w2ID)

	_, leafSPKI := makeEd25519Cosigner(mustParseID("32473.999"))
	isCAFalse := false
	isCATrue := true

	caCfg := &wgdemo.CAConfig{
		Version:   wgdemo.VersionPlants07,
		ID:        caID,
		LogNumber: 1,
		CACert: wgdemo.CACertConfig{
			CertConfigBase: wgdemo.CertConfigBase{
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(365 * 24 * time.Hour),
				KeyUsage:  wgdemo.KeyUsageConfig(x509.KeyUsageCertSign),
				IsCA:      &isCATrue,
			},
			MinSerial: wgdemo.SerialConfig{Log: 1, Index: 0},
			MaxSerial: wgdemo.SerialConfig{Log: 1, Index: 1000},
		},
	}

	caCertDER, err := wgdemo.CreateCACertificate(caCfg, caCosigner)
	if err != nil {
		panic(err)
	}
	caCert, err := wgdemo.ParseMTCCertGo126(caCertDER)
	if err != nil {
		panic(err)
	}

	// Build 3 entries in the official WG Demo CA issuance log:
	//   Entry 0: Standard valid end-entity certificate
	//   Entry 1: Oversized >65535-byte entry (65450-byte Private Use ext 0xF000)
	//   Entry 2: Subordinate CA certificate (BasicConstraints cA=TRUE)
	entry0 := &wgdemo.EntryConfig{
		CertConfigBase: wgdemo.CertConfigBase{
			NotBefore: now.Add(-time.Minute),
			NotAfter:  now.Add(7 * 24 * time.Hour),
			DNSNames:  []string{"valid.example"},
			KeyUsage:  wgdemo.KeyUsageConfig(x509.KeyUsageDigitalSignature),
			IsCA:      &isCAFalse,
		},
		PublicKey: leafSPKI,
	}

	bigExt := make([]byte, 4+65450)
	binary.BigEndian.PutUint16(bigExt[0:2], 0xF000)
	binary.BigEndian.PutUint16(bigExt[2:4], 65450)
	for i := 4; i < len(bigExt); i++ {
		bigExt[i] = 0x41
	}
	entry1Oversize := &wgdemo.EntryConfig{
		CertConfigBase: wgdemo.CertConfigBase{
			NotBefore: now.Add(-time.Minute),
			NotAfter:  now.Add(7 * 24 * time.Hour),
			DNSNames:  []string{"oversize.example"},
			KeyUsage:  wgdemo.KeyUsageConfig(x509.KeyUsageDigitalSignature),
			IsCA:      &isCAFalse,
		},
		PublicKey:          leafSPKI,
		MTCEntryExtensions: bigExt,
	}

	entry2SubCA := &wgdemo.EntryConfig{
		CertConfigBase: wgdemo.CertConfigBase{
			NotBefore: now.Add(-time.Minute),
			NotAfter:  now.Add(7 * 24 * time.Hour),
			DNSNames:  []string{"subca.example"},
			KeyUsage:  wgdemo.KeyUsageConfig(x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature),
			IsCA:      &isCATrue,
		},
		PublicKey: leafSPKI,
	}

	raw0, err := wgdemo.MarshalTBSCertificateLogEntry(wgdemo.VersionPlants07, caID, entry0)
	if err != nil {
		panic(err)
	}
	raw1, err := wgdemo.MarshalTBSCertificateLogEntry(wgdemo.VersionPlants07, caID, entry1Oversize)
	if err != nil {
		panic(err)
	}
	raw2, err := wgdemo.MarshalTBSCertificateLogEntry(wgdemo.VersionPlants07, caID, entry2SubCA)
	if err != nil {
		panic(err)
	}
	tree := wgdemo.NewStaticMerkleTree([][]byte{raw0, raw1, raw2})
	st03, err := wgdemo.SubtreeHash(tree, 0, 3)
	if err != nil {
		panic(err)
	}

	// Build verifier policy requiring CA + any 1 of {W1, W2}
	makePolicy := func(withLandmark bool) *wgdemo.Policy {
		p := &wgdemo.Policy{Version: wgdemo.VersionPlants07}
		if err := p.AddCA(caCert); err != nil {
			panic(err)
		}
		if err := p.AddCosigner(w1ID, wgdemo.SignatureAlgorithmEd25519, w1SPKI); err != nil {
			panic(err)
		}
		if err := p.AddCosigner(w2ID, wgdemo.SignatureAlgorithmEd25519, w2SPKI); err != nil {
			panic(err)
		}
		if err := p.AddGroup("witnesses", 1, []string{w1ID.String(), w2ID.String()}); err != nil {
			panic(err)
		}
		if err := p.RequireCosignersForAllCAs("witnesses"); err != nil {
			panic(err)
		}
		if withLandmark {
			if err := p.AddTrustedSubtree(caID, 1, 0, 3, st03); err != nil {
				panic(err)
			}
		}
		return p
	}

	// 3.1 POSITIVE: Valid standalone and landmark-relative certs pass WG Demo VerifyMTCProof
	validStandaloneDER, err := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner, w1Cosigner}, entry0, &wgdemo.CertificateConfig{}, 0, 0, 3)
	if err != nil {
		panic(err)
	}
	validStandaloneCert, _ := wgdemo.ParseMTCCertGo126(validStandaloneDER)
	_, errValidStandalone := wgdemo.VerifyMTCProof(validStandaloneCert, makePolicy(false))

	validLandmarkDER, err := wgdemo.CreateCertificate(caCfg, tree, nil, entry0, &wgdemo.CertificateConfig{}, 0, 0, 3)
	if err != nil {
		panic(err)
	}
	validLandmarkCert, _ := wgdemo.ParseMTCCertGo126(validLandmarkDER)
	resLM, errValidLM := wgdemo.VerifyMTCProof(validLandmarkCert, makePolicy(true))
	check("WG Demo POS: Valid standalone & landmark-relative certs verify", errValidStandalone == nil && errValidLM == nil && resLM.TrustedSubtree,
		fmt.Sprintf("standaloneErr=%v, landmarkErr=%v, trustedSubtree=%v", errValidStandalone, errValidLM, resLM.TrustedSubtree))

	// 3.2 NEGATIVE (WGLC #5): Oversized >65535-byte MTCLogEntry is ACCEPTED by WG Demo VerifyMTCProof!
	oversizeCertDER, err := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner, w1Cosigner}, entry1Oversize, &wgdemo.CertificateConfig{}, 1, 0, 3)
	if err != nil {
		panic(err)
	}
	oversizeCert, _ := wgdemo.ParseMTCCertGo126(oversizeCertDER)
	_, errOversizeVerify := wgdemo.VerifyMTCProof(oversizeCert, makePolicy(false))
	check("WG Demo NEG [WGLC #5]: VerifyMTCProof accepts >65535B MTCLogEntry", len(raw1) > 65535 && errOversizeVerify == nil,
		fmt.Sprintf("entryBytes=%d (>65535), verifyErr=%v", len(raw1), errOversizeVerify))

	// 3.3 NEGATIVE (WGLC #5): Non-minimal RELATIVE-OID cosigner_id (0x80 prefix) passes parseMTCProof!
	nonMinW1 := append([]byte{0x80}, w1ID...)
	nonMinCertDER, err := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner, w1Cosigner}, entry0, &wgdemo.CertificateConfig{
		ExtraCosignatures: []wgdemo.Cosignature{{CosignerID: nonMinW1, Signature: []byte{0x01, 0x02}}},
	}, 0, 0, 3)
	if err != nil {
		panic(err)
	}
	nonMinCert, _ := wgdemo.ParseMTCCertGo126(nonMinCertDER)
	numSigsParsed, errNonMinParse := wgdemo.ParseMTCProof(wgdemo.VersionPlants07, nonMinCert)
	check("WG Demo NEG [WGLC #5]: parseMTCProof accepts non-minimal RELATIVE-OID", errNonMinParse == nil && numSigsParsed == 3,
		fmt.Sprintf("err=%v, parsedSigs=%d (non-minimal 0x80 prefix not rejected)", errNonMinParse, numSigsParsed))

	// 3.4 NEGATIVE (WGLC #5): 64-byte TrustAnchorID overflows uint8 ASCII length in cosignedMessage (32B fits)
	long64TAI := make(wgdemo.TrustAnchorID, 64)
	for i := range long64TAI {
		long64TAI[i] = 0x7f
	}
	max32TAI := long64TAI[:32]
	logID1 := wgdemo.LogID(wgdemo.VersionPlants07, caID, 1)
	_, errLong64 := wgdemo.CosignedMessage(wgdemo.VersionPlants07, long64TAI, logID1, 0, 0, 3, &st03)
	_, errMax32 := wgdemo.CosignedMessage(wgdemo.VersionPlants07, max32TAI, logID1, 0, 0, 3, &st03)
	check("WG Demo POS/NEG [WGLC #5]: 64B TAI overflows u8 ASCII; 32B TAI fits", errLong64 != nil && errMax32 == nil,
		fmt.Sprintf("64B err=%v | 32B err=%v", errLong64, errMax32))

	// 3.5 NEGATIVE (WGLC #5 differential): Landmark cert with misordered signatures REJECTED in Step 2 by WG Demo
	badOrderLMDER, err := wgdemo.CreateCertificate(caCfg, tree, nil, entry0, &wgdemo.CertificateConfig{
		DontSortCosigners: true,
		ExtraCosignatures: []wgdemo.Cosignature{
			{CosignerID: w2ID, Signature: []byte{0x01}},
			{CosignerID: w1ID, Signature: []byte{0x02}},
		},
	}, 0, 0, 3)
	if err != nil {
		panic(err)
	}
	badOrderLMCert, _ := wgdemo.ParseMTCCertGo126(badOrderLMDER)
	_, errBadOrderLM := wgdemo.VerifyMTCProof(badOrderLMCert, makePolicy(true))
	check("WG Demo POS/DIFF [WGLC #5]: Step 2 rejects misordered landmark sigs", errBadOrderLM != nil,
		fmt.Sprintf("WG Demo rejects (BoringSSL skips on Step 11): err=%v", errBadOrderLM))

	// 3.6 NEGATIVE (WGLC #6): Invalid signature from recognized W2 alongside valid {CA, W1} is ACCEPTED non-fatally
	badW2CertDER, err := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner, w1Cosigner}, entry0, &wgdemo.CertificateConfig{
		ExtraCosignatures: []wgdemo.Cosignature{
			{CosignerID: w2ID, Signature: make([]byte, 64)},
		},
	}, 0, 0, 3)
	if err != nil {
		panic(err)
	}
	badW2Cert, _ := wgdemo.ParseMTCCertGo126(badW2CertDER)
	resBadW2, errBadW2 := wgdemo.VerifyMTCProof(badW2Cert, makePolicy(false))
	check("WG Demo NEG [WGLC #6]: Bad sig from recognized W2 ignored if quorum met", errBadW2 == nil && len(resBadW2.VerifyErrors) == 1,
		fmt.Sprintf("verifyErr=%v, nonFatalVerifyErrors=%d", errBadW2, len(resBadW2.VerifyErrors)))

	// 3.7 NEGATIVE (WGLC #8): Subordinate CA cert (BasicConstraints cA=TRUE) passes VerifyMTCProof!
	subCACertDER, err := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner, w1Cosigner}, entry2SubCA, &wgdemo.CertificateConfig{}, 2, 0, 3)
	if err != nil {
		panic(err)
	}
	subCACert, _ := wgdemo.ParseMTCCertGo126(subCACertDER)
	_, errSubCA := wgdemo.VerifyMTCProof(subCACert, makePolicy(false))
	check("WG Demo NEG [WGLC #8]: VerifyMTCProof accepts cA=TRUE subordinate CA", subCACert.IsCA && errSubCA == nil,
		fmt.Sprintf("IsCA=%v, verifyErr=%v", subCACert.IsCA, errSubCA))

	// 3.8 NEGATIVE (WGLC #1): cosignedMessage forbids timestamp > 0 on subtree [4, 8)
	_, errWGTsNonZero := wgdemo.CosignedMessage(wgdemo.VersionPlants07, w1ID, logID1, uint64(now.Unix()), 4, 8, &st03)
	check("WG Demo NEG [WGLC #1]: cosignedMessage rejects timestamp>0 on [4,8)", errWGTsNonZero != nil,
		fmt.Sprintf("err=%v", errWGTsNonZero))

	// 3.9 NEGATIVE (WGLC #7): Cached trusted subtree [0, 3) survives cosigner policy removal in Policy without flush!
	// Use a standalone cert on batch subtree [0, 1) (not cached) vs landmark cert on cached [0, 3).
	standalone01DER, err := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner, w1Cosigner}, entry0, &wgdemo.CertificateConfig{}, 0, 0, 1)
	if err != nil {
		panic(err)
	}
	standalone01Cert, _ := wgdemo.ParseMTCCertGo126(standalone01DER)
	polStaleLM := makePolicy(true)
	// Before policy change, standalone [0, 1) passes (POSITIVE)
	_, errStandaloneBeforeChange := wgdemo.VerifyMTCProof(standalone01Cert, polStaleLM)
	// Remove W1 and W2 by requiring a brand-new witness W3 that never cosigned [0, 3)
	w3ID := mustParseID("32473.103")
	_, w3SPKI := makeEd25519Cosigner(w3ID)
	_ = polStaleLM.AddCosigner(w3ID, wgdemo.SignatureAlgorithmEd25519, w3SPKI)
	polStaleLM.RequirementsForAllCAs = nil
	_ = polStaleLM.RequireCosignersForAllCAs(w3ID.String())
	_, errStandaloneAfterChange := wgdemo.VerifyMTCProof(standalone01Cert, polStaleLM)
	resLMAfterChange, errLMAfterChange := wgdemo.VerifyMTCProof(validLandmarkCert, polStaleLM)
	check("WG Demo NEG [WGLC #7]: Cached landmark survives cosigner policy change", errStandaloneBeforeChange == nil && errStandaloneAfterChange != nil && errLMAfterChange == nil && resLMAfterChange.TrustedSubtree,
		fmt.Sprintf("beforeOK=%v, standaloneAfterRejected=%v, cachedLandmarkStillAccepted=%v", errStandaloneBeforeChange == nil, errStandaloneAfterChange != nil, errLMAfterChange == nil))

	// =========================================================================
	// SUITE 4: Real NIST FIPS 204 ML-DSA-44 (cloudflare/circl) ctx Interop Test
	// =========================================================================
	fmt.Println("\n--- Suite 4: Real FIPS 204 ML-DSA-44 (circl) ctx Parameter Test [WGLC #3] ---")
	mlPub, mlPriv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	cosignedBytes, err := wgdemo.CosignedMessage(wgdemo.VersionPlants07, w1ID, logID1, 0, 0, 3, &st03)
	if err != nil {
		panic(err)
	}
	sigEmptyCtx := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(mlPriv, cosignedBytes, nil, false, sigEmptyCtx); err != nil {
		panic(err)
	}
	// POSITIVE: Verifier using FIPS 204 empty ctx=nil accepts
	mlOkEmpty := mldsa44.Verify(mlPub, cosignedBytes, nil, sigEmptyCtx)
	// NEGATIVE (WGLC #3): Verifier using Sec 12.8-style ctx="mtc-subtree/v1" silently FAILS!
	mlFailNamedCtx := !mldsa44.Verify(mlPub, cosignedBytes, []byte("mtc-subtree/v1"), sigEmptyCtx)
	check("FIPS 204 ML-DSA-44 POS/NEG [WGLC #3]: empty ctx passes, named ctx fails", mlOkEmpty && mlFailNamedCtx,
		fmt.Sprintf("verify(ctx=\"\")=%v, verify(ctx=\"mtc-subtree/v1\")=%v, sigBytes=%d", mlOkEmpty, !mlFailNamedCtx, len(sigEmptyCtx)))

	// =========================================================================
	// SUITE 5: Adversarial Underspecification Tests Against Real Go Crypto & CAs
	// =========================================================================
	fmt.Println("\n--- Suite 5: Underspecification Differentials (Real ECDSA, DER TLV, min>max, 33B proof) ---")

	// 5.1 [U3 / WGLC #3]: Real ECDSA P-256 ASN.1 DER vs IEEE P1363 r||s wire encoding divergence!
	ecID := mustParseID("32473.109")
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	ecSPKI, err := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	if err != nil {
		panic(err)
	}
	ecMsg, err := wgdemo.CosignedMessage(wgdemo.VersionPlants07, ecID, logID1, 0, 0, 3, &st03)
	if err != nil {
		panic(err)
	}
	ecDigest := sha256.Sum256(ecMsg)
	ecR, ecS, err := ecdsa.Sign(rand.Reader, ecPriv, ecDigest[:])
	if err != nil {
		panic(err)
	}
	// Signer A: ASN.1 DER ECDSA-Sig-Value (PKIX style)
	ecSigDER, err := ecdsa.SignASN1(rand.Reader, ecPriv, ecDigest[:])
	if err != nil {
		panic(err)
	}
	// Signer B: IEEE P1363 fixed-width 64-byte r || s (JWS / WebCrypto / DNSSEC style)
	ecSigP1363 := make([]byte, 64)
	ecR.FillBytes(ecSigP1363[:32])
	ecS.FillBytes(ecSigP1363[32:])
	// Confirm P1363 signature is cryptographically valid for the exact same digest!
	p1363ValidMath := ecdsa.Verify(&ecPriv.PublicKey, ecDigest[:], ecR, ecS)

	makeECPolicy := func() *wgdemo.Policy {
		p := &wgdemo.Policy{Version: wgdemo.VersionPlants07}
		_ = p.AddCA(caCert)
		_ = p.AddCosigner(ecID, wgdemo.SignatureAlgorithmP256WithSHA256, ecSPKI)
		_ = p.RequireCosignersForAllCAs(ecID.String())
		return p
	}
	certEcDER, _ := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner}, entry0, &wgdemo.CertificateConfig{
		ExtraCosignatures: []wgdemo.Cosignature{{CosignerID: ecID, Signature: ecSigDER}},
	}, 0, 0, 3)
	certEcP1363, _ := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner}, entry0, &wgdemo.CertificateConfig{
		ExtraCosignatures: []wgdemo.Cosignature{{CosignerID: ecID, Signature: ecSigP1363}},
	}, 0, 0, 3)
	parsedEcDER, _ := wgdemo.ParseMTCCertGo126(certEcDER)
	parsedEcP1363, _ := wgdemo.ParseMTCCertGo126(certEcP1363)
	_, errEcDER := wgdemo.VerifyMTCProof(parsedEcDER, makeECPolicy())
	_, errEcP1363 := wgdemo.VerifyMTCProof(parsedEcP1363, makeECPolicy())
	check("WG Demo POS/NEG [U3]: ECDSA P-256 DER passes; valid P1363 r||s fails", p1363ValidMath && errEcDER == nil && errEcP1363 != nil,
		fmt.Sprintf("DER(%dB) err=%v | P1363(%dB, mathValid=%v) err=%v", len(ecSigDER), errEcDER, len(ecSigP1363), p1363ValidMath, errEcP1363))

	// 5.2 [U7 / PR #3]: cosigner_id full DER RELATIVE-OID TLV (0x0d len ...) vs contents octets!
	w1SigRaw, _ := w1Cosigner.Sign(logID1, 0, 3, &st03)
	w1TLV := append([]byte{0x0d, byte(len(w1ID))}, w1ID...)
	certTLVCID, _ := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner}, entry0, &wgdemo.CertificateConfig{
		ExtraCosignatures: []wgdemo.Cosignature{{CosignerID: w1TLV, Signature: w1SigRaw}},
	}, 0, 0, 3)
	parsedTLVCID, _ := wgdemo.ParseMTCCertGo126(certTLVCID)
	tlvParsedCount, errTLVParse := wgdemo.ParseMTCProof(wgdemo.VersionPlants07, parsedTLVCID)
	_, errTLVVerify := wgdemo.VerifyMTCProof(parsedTLVCID, makePolicy(false))
	check("WG Demo NEG [U7]: DER TLV cosigner_id parses OK then silently ignored", errTLVParse == nil && tlvParsedCount == 2 && errTLVVerify != nil,
		fmt.Sprintf("parseErr=%v (sigs=%d), verifyErr=%v (valid W1 sig ignored!)", errTLVParse, tlvParsedCount, errTLVVerify))

	// 5.3 [U9 / PR #9]: minSerial > maxSerial in MTCCertificationAuthority!
	caCfgMinGtMax := *caCfg
	caCfgMinGtMax.CACert.MinSerial = wgdemo.SerialConfig{Log: 1, Index: 500}
	caCfgMinGtMax.CACert.MaxSerial = wgdemo.SerialConfig{Log: 1, Index: 100}
	caMinGtMaxDER, err := wgdemo.CreateCACertificate(&caCfgMinGtMax, caCosigner)
	if err != nil {
		panic(err)
	}
	caMinGtMaxCert, _ := wgdemo.ParseMTCCertGo126(caMinGtMaxDER)
	polMinGtMax := &wgdemo.Policy{Version: wgdemo.VersionPlants07}
	errAddMinGtMax := polMinGtMax.AddCA(caMinGtMaxCert)
	_ = polMinGtMax.AddCosigner(w1ID, wgdemo.SignatureAlgorithmEd25519, w1SPKI)
	_ = polMinGtMax.RequireCosignersForAllCAs(w1ID.String())
	_, errVerifyMinGtMax := wgdemo.VerifyMTCProof(validStandaloneCert, polMinGtMax)
	check("WG Demo NEG [U9]: minSerial>maxSerial accepted by AddCA -> revokes all", errAddMinGtMax == nil && errVerifyMinGtMax != nil,
		fmt.Sprintf("AddCA err=%v, VerifyMTCProof err=%v", errAddMinGtMax, errVerifyMinGtMax))

	// 5.4 [U11 / PR #3]: 33-byte inclusion_proof (33 % 32 != 0) & 0-byte signature in Boulder!
	var proof33B []byte
	proof33B = binary.BigEndian.AppendUint16(proof33B, 0)                      // empty extensions
	proof33B = append(proof33B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2)           // start=0, end=2
	proof33B = binary.BigEndian.AppendUint16(proof33B, 33)                    // 33 bytes != mod 32!
	proof33B = append(proof33B, make([]byte, 33)...)
	proof33B = append(proof33B, 0, 0, 0)                                      // empty signatures
	_, errBoulder33B := bproof.UnmarshalMTCProof(proof33B)
	check("Boulder POS [U11]: UnmarshalMTCProof rejects 33-byte inclusion_proof", errBoulder33B != nil,
		fmt.Sprintf("err=%v (contrasts with draft-09 omitting explicit mod-HASH_SIZE check)", errBoulder33B))

	// 5.5 [U3]: 0-byte signature allowed by opaque signature<0..2^16-1> in BOTH Boulder & WG Demo!
	var proofZeroSig []byte
	proofZeroSig = binary.BigEndian.AppendUint16(proofZeroSig, 0)
	proofZeroSig = append(proofZeroSig, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
	proofZeroSig = binary.BigEndian.AppendUint16(proofZeroSig, 0)
	zeroSigRec := []byte{1, 0x01, 0, 0} // cosigner_id=0x01, signature_len=0
	proofZeroSig = append(proofZeroSig, 0, 0, byte(len(zeroSigRec)))
	proofZeroSig = append(proofZeroSig, zeroSigRec...)
	parsedZeroB, errZeroB := bproof.UnmarshalMTCProof(proofZeroSig)
	certZeroSigWG, _ := wgdemo.CreateCertificate(caCfg, tree, []*wgdemo.Cosigner{caCosigner, w1Cosigner}, entry0, &wgdemo.CertificateConfig{
		ExtraCosignatures: []wgdemo.Cosignature{{CosignerID: mustParseID("32473.9999"), Signature: []byte{}}},
	}, 0, 0, 3)
	parsedZeroWG, _ := wgdemo.ParseMTCCertGo126(certZeroSigWG)
	_, errZeroWG := wgdemo.VerifyMTCProof(parsedZeroWG, makePolicy(false))
	check("Boulder & WG Demo NEG [U3]: 0-byte signature accepted in MTCProof", errZeroB == nil && len(parsedZeroB.Signatures[0].Signature) == 0 && errZeroWG == nil,
		fmt.Sprintf("Boulder err=%v (sigLen=0) | WG Demo err=%v", errZeroB, errZeroWG))

	fmt.Printf("\nSUMMARY: %d PASSED, %d FAILED across Boulder + Torchwood + Official IETF WG Demo CA + FIPS 204 ML-DSA-44 + ECDSA P-256.\n", passed, failed)
	if failed > 0 {
		os.Exit(1)
	}
}
