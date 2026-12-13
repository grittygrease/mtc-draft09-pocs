# Merkle Tree Certificates (`draft-09`): Architecture, Co-Path & Wire Diagrams

*Illustrative sizing uses Section 6.5's Web PKI short-lived issuance rates with SHA-256. A "set" is an issuance interval covered by at most two aligned subtrees of the append-only log; hash counts are per-certificate co-path lengths, not root counts.*

---

## Diagram 1: Tree, Covering Sets & Co-Path

Concrete example from `draft-09` Figures 6 and 10: new issuance interval `[5, 13)` inside log `[0, 13)` is covered by `[4, 8)` and `[8, 13)`. Leaf `10` proves membership in `[8, 13)` using three transmitted co-path hashes (`11`, `[8, 10)`, `12`). Blue borders mark covering roots, amber nodes are transmitted co-path hashes, and teal nodes are computed locally.

```mermaid
flowchart TD
    subgraph TREE["Full log [0,13): covering new entries [5,13)"]
        T["Full log root [0,13)"]
        N08["[0,8)"]
        N04["[0,4)"]
        R48["Cover root [4,8)"]
        R813["Cover root [8,13)"]
        C812["Computed [8,12)"]
        C1012["Computed [10,12)"]
        L10["Local hash of leaf 10"]
        P11["Co-path hash 11"]
        P810["Co-path hash [8,10)"]
        P12["Co-path hash 12"]

        T --- N08
        T --- R813
        N08 --- N04
        N08 --- R48
        R813 <-- C812
        R813 <-- P12
        C812 <-- P810
        C812 <-- C1012
        C1012 <-- L10
        C1012 <-- P11
    end

    subgraph SETS["Same covering rule at two cadences"]
        S["2-second standalone batch\n~3,000 new entries\n2 covering roots\n~12 co-path hashes per cert\nPolicy cosignatures required"]
        L["1-hour landmark interval\n~5.4M new entries\n2 covering roots\n~23 co-path hashes per cert\nNo cosignatures required in cert"]
    end

    classDef context fill:#f8fafc,stroke:#94a3b8,color:#334155
    classDef cover fill:#eef2ff,stroke:#4338ca,stroke-width:3px,color:#312e81
    classDef computed fill:#ecfdf5,stroke:#0f766e,color:#134e4a
    classDef coverComputed fill:#ecfdf5,stroke:#4338ca,stroke-width:3px,color:#134e4a
    classDef proof fill:#fffbeb,stroke:#d97706,stroke-width:2px,color:#78350f

    class T,N08,N04,S,L context
    class R48 cover
    class R813 coverComputed
    class C812,C1012,L10 computed
    class P11,P810,P12 proof
```

```text
FULL APPEND-ONLY CA LOG

                             [0,13)
                         /             \
                    [0,8)             * [8,13) C
                   /     \              /       \
               [0,4)   * [4,8)     [8,12) C     12 P
                                    /     \
                              [8,10) P   [10,12) C
                                           /    \
                                         10 C   11 P

  * Covering roots     P Transmitted hash     C Computed locally

  New interval:  [5,13)  ->  [4,8) + [8,13)
  Left cover includes the already logged leaf 4.

  Co-path order:    11, [8,10), 12          3 hashes = 96 B
  Computed spine:   10 -> [10,12) -> [8,12) -> [8,13)
  Sibling sides:         right       left       right


SAME LOG, TWO COVERING CADENCES

                       Standalone batch       Landmark interval
  Time span            2 seconds              1 hour
  New entries          ~3,000                  ~5.4 million
  Covering roots       2                      2
  Per-cert co-path     ~12 hashes / 384 B      ~23 hashes / 736 B
  Cert cosignatures    Required by policy      None required

  A certificate proves membership in ONE covering subtree.
  Neither the full log nor both roots travel in its MTCProof.
```

---

## Diagram 2: Two-Channel Delivery & Trust Boundaries

Depicts the delegated hourly update-service deployment permitted by Section 7.4. "Roots only" means zero per-certificate co-paths travel over the background update channel (updates still carry authenticated CA/log/range and expiry metadata).

```mermaid
flowchart LR
    CA["CA and append-only issuance log"]
    S["Server (ACME client)"]
    W["Independent witnesses and mirrors [2]"]
    M["Monitors [4]"]

    subgraph CERT["TLS Certificate payloads"]
        ST["Standalone\nTBSCert + co-path\nCA and policy cosignatures"]
        LR["Landmark-relative [3]\nTBSCert + co-path\nCosignatures optional"]
    end

    subgraph VENDOR["Vendor update trust boundary"]
        U["Online hourly update service [3]\nVerify cosigner policy and consistency\nSign update package"]
    end

    subgraph CLIENT["Client trust boundary"]
        V["Certificate verifier [1][2]"]
        R["Trusted subtree cache [4]"]
    end

    CA -->|"ACME download"| S
    S --> ST
    S --> LR
    ST --> V
    LR --> V

    CA -->|"Checkpoints, proofs; tiles to mirrors"| W
    W -->|"Subtree cosignatures"| CA
    W -->|"Independent checkpoints; mirror tiles"| M

    CA -->|"Landmarks and subtree proofs"| U
    W -->|"Cosigned checkpoints"| U
    U -->|"32 B roots + metadata; zero co-paths"| R
    R -->|"Match CA, log, start, end, root"| V

    classDef actor fill:#f8fafc,stroke:#64748b,color:#0f172a
    classDef certificate fill:#eff6ff,stroke:#2563eb,color:#1e3a8a
    classDef trust fill:#ecfdf5,stroke:#0f766e,stroke-width:2px,color:#134e4a
    classDef seam fill:#fff7ed,stroke:#c2410c,stroke-width:2px,color:#7c2d12

    class CA,S,W,M actor
    class ST,LR certificate
    class V,R trust
    class U seam
```

```text
CERTIFICATE CHANNEL

  CA -- ACME download --> Server -- TLS Certificate --> Client [1][2]
                           |
                           +-- Standalone
                           |   TBSCert + co-path + cosignatures
                           |
                           +-- Landmark-relative [3]
                               TBSCert + co-path
                               Cosignatures optional

  ClientHello trust_anchors selects a supported certificate form.


BACKGROUND ROOT CHANNEL

  CA / cosigners
       |
       | landmarks, signed checkpoints, consistency proofs
       v
  +-- Client vendor trust boundary -----------------------+
  | Online hourly update service [3]                      |
  | Verify cosigner policy and consistency                |
  | Sign authenticated update package                     |
  +-------------------------------------------------------+
       |
       | 32 B per trusted root, plus identifying/expiry metadata
       | ZERO certificate co-paths
       v
  Client trusted subtree cache [4] ---> TLS root comparison


AUDIT PLANE

  CA ---> Witnesses / mirrors [2] ---> Monitors [4]
       checkpoints + proofs        independent checkpoints
       tiles to mirrors            tiles from mirrors

  CA <--- Subtree cosignatures --- Witnesses / mirrors
```

| Seam | Surviving WGLC Issue |
| :--- | :--- |
| **[1]** | `timestamp = 0` supplies no signing-time evidence; evaluating cosigner lifecycle or operator history against CA-controlled `notBefore` allows backdating. |
| **[2]** | `CosignedSubtree` signs root bytes without a `HASH` identifier; future hash profiles require an immutable binding between log identity/label and `HASH`. |
| **[3]** | Delegated verification places an automated hourly online pipeline inside the client TCB, and a signature-free landmark cert alone provides no transferable evidence of CA issuance. |
| **[4]** | Trust-policy changes require invalidating or revalidating cached subtrees (and dropping expired landmarks); monitors need independent checkpoint exposure and coverage of permitted failover logs through `maxSerial >> 48`. |

---

## Diagram 3: Wire Anatomy & Authentication Boundaries

Expanded length prefixes match the TLS presentation vectors in Sections 5.2.1, 5.3.1, and 6.2. Arrows represent verifier reconstruction rather than extra wire fields.

```mermaid
flowchart LR
    E["MTCLogEntry (HASHED: 0x00 || entry)\nu16 len(extensions) | extensions\nu16 type | select(type)\nnull_entry: Empty payload\ntbs_cert_entry: DER contents\n--\nOutside leaf: serialNumber\nStep 3 includes the u16 prefix\nextensions precedes select(type)"]

    P["MTCProof (WIRE: signatureValue)\nu16 len(extensions) | extensions\nu48 start | u48 end\nu16 len(inclusion_proof) | co-path\nu24 len(signatures) | Cosignatures\n  u8 len(cosigner_id) | cosigner_id\n  u16 len(signature) | signature\n--\nNo timestamp or root field\nNot signed directly by cosigners"]

    C["CosignedSubtree (SIGNED MESSAGE)\nlabel[12]: subtree/v1 + LF + NUL\nu8 len(cosigner_name) | cosigner_name\nu64 timestamp\nu8 len(log_origin) | log_origin\nu64 start | u64 end\nsubtree_hash[HASH_SIZE]\n--\nHASH identifier absent\ntimestamp=0: untimed subtree\nFIPS 204 ctx: unprofiled input"]

    E -->|"entry_hash feeds co-path"| P
    P -->|"reconstruct root & signed inputs"| C

    classDef leaf fill:#ecfdf5,stroke:#0f766e,stroke-width:2px,color:#134e4a
    classDef transport fill:#eff6ff,stroke:#2563eb,stroke-width:2px,color:#1e3a8a
    classDef signed fill:#fff7ed,stroke:#c2410c,stroke-width:2px,color:#7c2d12

    class E leaf
    class P transport
    class C signed
```

```text
MTCLogEntry                         HASH(0x00 || entry)
+------------------------------------------------------------------+
| u16 extensions_length | extensions bytes                         |
| u16 type | select(type)                                          |
|   null_entry:     Empty                                          |
|   tbs_cert_entry: DER contents of TBSCertificateLogEntry         |
+------------------------------------------------------------------+
  Step 3 MUST include the two-byte extensions length.
  extensions precedes select(type), including for null_entry.
  serialNumber is absent; log/index supplies its binding.


MTCProof                            Certificate.signatureValue
+------------------------------------------------------------------+
| u16 extensions_length | extensions bytes                         |
| u48 start | u48 end                                              |
| u16 inclusion_proof_length | co-path hash bytes                  |
| u24 signatures_length | Cosignature records                      |
|   u8 cosigner_id_length | cosigner_id                            |
|   u16 signature_length | signature bytes                         |
+------------------------------------------------------------------+
  No timestamp or subtree_hash field; both are reconstructed.
  This container is not itself the cosigner's signed message.
  TLS CertificateVerify still authenticates its handshake encoding.


CosignedSubtree                     SIGNED MESSAGE
+------------------------------------------------------------------+
| label[12] = "subtree/v1\n\0"                                     |
| u8 cosigner_name_length | cosigner_name                          |
| u64 timestamp                                                    |
| u8 log_origin_length | log_origin                                |
| u64 start | u64 end                                              |
| subtree_hash[HASH_SIZE]                                          |
+------------------------------------------------------------------+
  timestamp = 0: untimed subtree; required for MTCProof signatures.
  timestamp > 0: latest checkpoint; start = 0.
  HASH algorithm identifier: absent from these signed bytes.
  FIPS 204 ctx: separate algorithm input; not explicitly profiled.
```

---

## Critique of `draft-09` Figures 1 & 2

1. **Figure 1:** Repeating identical triangle trees across CA and cosigners obscures the difference between whole-log checkpoints, covering-subtree cosignatures, and per-certificate co-paths.
2. **Figure 2:** Drawing `Update Channel` as an empty box hides who verifies cosigned checkpoints and consistency proofs, who signs the update stream, and what enters the client's trusted computing base when verification is delegated.
3. **Both figures:** Unlabeled transport arrows blur ACME issuance, TLS `Certificate` delivery, monitor log retrieval, and background root distribution.
