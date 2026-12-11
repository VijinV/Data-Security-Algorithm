# HelixLock — Layer 2: Genetics-Inspired Engine (Design & Implementation Scope)

> **Reference:** Phase 2 of [HelixLock_Build_Phases.md](HelixLock_Build_Phases.md#L43-L60) & §4.2–4.4 of [Project_Execution_Plan.md](Project_Execution_Plan.md#L90-L107)  
> **Target Package:** `layer2/` (Phase 2 Owner: Amrit Krishnan U.)  
> **Upstream Dependency:** `layer1/` (Phase 1 — complete)

---

## 1. What We Are Trying to Achieve

Layer 2 is the second cryptographic stage of **HelixLock**. Its goal is to provide a **standalone, reversible, key-dependent symbolic transformation engine** modeled on the central dogma of molecular biology (**Binary → DNA → mRNA → Protein**) that:

1. **Adds structural heterogeneity (confusion + diffusion):** Complements Layer 1's bitwise arithmetic/logical transforms (XOR, XNOR, bit rotation) with a fundamentally different algebraic structure (2-bit base encoding, base-level transcription, and 6-bit / 3-base codon substitution).
2. **Eliminates static-table vulnerabilities:** Unlike textbook DNA-encoding schemes that rely on fixed public mappings (e.g., `00→A, 01→C, 10→G, 11→T` and the standard biological codon table), **every lookup table in Layer 2 is deterministically derived from the master key**.
3. **Guarantees exact 100% lossless reversibility:** Every forward transformation must be a strict **bijection** (one-to-one, onto, collision-free) so that `layer2_decrypt(layer2_encrypt(data, key), key) == data` holds for arbitrary binary inputs of any length (including empty bytes, 1-byte payloads, non-text binaries, and Layer 1 outputs).
4. **Supports both standalone and chained execution:** Works independently (for unit testing, benchmarking Layer 2 in isolation, and `LayerMode.layer2`) and chains seamlessly behind Layer 1 (`Layer 1 → Layer 2`) in Phase 3 (`helixlock.encrypt` / `helixlock.decrypt`).

---

## 2. What We Are Trying to Build

We are building a self-contained Python package under `layer2/` that mirrors the clean, modular architecture of [layer1/](../layer1/README.md):

```
layer2/
├── __init__.py          # Public API re-exports (layer2_encrypt, layer2_decrypt, table builders)
├── tables.py            # Keyed permutation generators for Base, Transcription, and Codon tables
├── dna.py               # binary_to_dna / dna_to_binary (2-bit ↔ {A, C, G, T})
├── mrna.py              # dna_to_mrna / mrna_to_dna (keyed transcription)
├── protein.py           # mrna_to_protein / protein_to_mrna (64-entry keyed codon S-box + packing)
├── cipher.py            # End-to-end layer2_encrypt / layer2_decrypt pipeline
└── README.md            # Module reference, table specs, and key-derivation format
```

### Transformation Pipeline

#### Forward (`layer2_encrypt`)
```
Binary Input (bytes)
  │
  ▼  1. Binary → DNA  (keyed 2-bit → {A, C, G, T} mapping; 4 bases per byte)
DNA String
  │
  ▼  2. DNA → mRNA    (keyed transcription substitution: {A, C, G, T} → {A, C, G, U})
mRNA String
  │
  ▼  3. Codon Alignment / Padding  (pad base stream to a multiple of 3 bases)
Aligned mRNA String (length = 3 × K bases)
  │
  ▼  4. mRNA → Protein  (group into 3-base codons; map via keyed 64-entry codon table)
Encoded Output (bytes)
```

#### Reverse (`layer2_decrypt`)
```
Encoded Output (bytes)
  │
  ▼  1. Protein → mRNA  (unpack & invert keyed 64-entry codon S-box)
Aligned mRNA String
  │
  ▼  2. Strip Codon Padding  (recover exact base length)
mRNA String
  │
  ▼  3. mRNA → DNA    (inverse keyed transcription substitution)
DNA String
  │
  ▼  4. DNA → Binary  (inverse keyed 2-bit → {A, C, G, T} mapping)
Recovered Binary (bytes)
```

### The Three Keyed Tables

| Stage | Domain → Codomain | Table Size | Permutation Space | Purpose |
|---|---|---|---|---|
| **1. Binary ↔ DNA** | `{00, 01, 10, 11}` ↔ `{A, C, G, T}` | 4 entries | $4! = 24$ | Keyed bit-pair to nucleotide encoding |
| **2. DNA ↔ mRNA** | `{A, C, G, T}` ↔ `{A, C, G, U}` | 4 entries | $4! = 24$ | Keyed transcription substitution (generalizes fixed `T→U`) |
| **3. mRNA ↔ Protein** | `{A, C, G, U}³` (64 codons) ↔ 64 symbols / 6-bit values | 64 entries | $64! \approx 1.27 \times 10^{89}$ | **Keyed 6-bit S-box** (core confusion layer) |

---

## 3. How Layer 2 Communicates with Layer 1

Layer 1 and Layer 2 are **decoupled modules** that communicate through two clean contracts rather than importing each other's internals:

### 3.1 Data Contract (Intermediate Ciphertext)

- **Layer 1 output ([layer1/cipher.py](../layer1/cipher.py)):**
  - `layer1_encrypt(plaintext_bytes: bytes, key: bytes, block_size: int = 16) -> bytes`
  - Returns raw `bytes` whose length is always a multiple of `block_size` (`ceil((len(plaintext) + 1) / 16) * 16`, minimum 16 bytes), with PKCS#7 padding embedded inside the encrypted blocks.
- **Layer 2 input:**
  - `layer2_encrypt(binary_data: bytes, key: bytes) -> bytes`
  - Accepts arbitrary `bytes` (or `bytearray`), treating Layer 1's output as an opaque binary stream.
- **Chaining in Phase 3 (`helixlock` orchestrator):**
  - **Encrypt:** `plaintext → layer1_encrypt(plaintext, key) → intermediate_bytes → layer2_encrypt(intermediate_bytes, key) → ciphertext`
  - **Decrypt:** `ciphertext → layer2_decrypt(ciphertext, key) → intermediate_bytes → layer1_decrypt(intermediate_bytes, key) → plaintext`
- **Important Alignment Rule:** Because 1 byte = 4 bases (`2 bits/base`) and 1 codon = 3 bases, an arbitrary `N`-byte payload yields `4N` bases. Even a 16-byte Layer 1 block gives `64` bases (`64 mod 3 = 1`). Layer 2 must therefore manage **its own codon-boundary alignment/padding** internally without assuming `len(binary_data) % 3 == 0`.

### 3.2 Key-Sharing Contract (Domain-Separated Master Key)

Both layers receive the **same symmetric master key** `key: bytes` (default 32 bytes / 256 bits generated by `layer1.generate_key(32)` via `secrets.token_bytes`), and **never share raw derived subkeys**:

- **Layer 1 ([layer1/key_schedule.py](../layer1/key_schedule.py))** derives per-block material using HMAC-SHA256 with contexts:
  - `b"HelixLock-L1-Subkey"`
  - `b"HelixLock-L1-Mask"`
  - `b"HelixLock-L1-Shift"`
- **Layer 2** derives its table seeds from the same master `key` using HMAC-SHA256 with **distinct Layer 2 domain-separation contexts**:
  - `b"HelixLock-L2-BaseMap"` → deterministic Fisher–Yates shuffle of `{A, C, G, T}`
  - `b"HelixLock-L2-Transcription"` → deterministic Fisher–Yates shuffle of `{A, C, G, U}`
  - `b"HelixLock-L2-CodonTable"` → deterministic Fisher–Yates shuffle of the 64-entry codon codomain

> **Why this matters:** Domain separation guarantees cryptographic independence between Layer 1's bitwise subkeys/masks and Layer 2's biological lookup tables—even though the user or API client only manages a single master key (`key_hex`).

### 3.3 API & Schema Integration Contract

The existing FastAPI backend ([api/schemas.py](../api/schemas.py) and [api/routers/crypto.py](../api/routers/crypto.py)) already includes stubbed extension points for Layer 2:
- `LayerMode` enum has commented placeholders for `layer2 = "layer2"` and `both = "both"`.
- `_encrypt` / `_decrypt` dispatch functions in `api/routers/crypto.py` are structured to route `LayerMode.layer2` and `LayerMode.both` once Phase 2 and Phase 3 land.
- Note: [api/schemas.py](../api/schemas.py#L148-L152) and [api/routers/crypto.py](../api/routers/crypto.py#L312) currently validate `len(ciphertext) % 16 != 0` assuming Layer 1 output; when Layer 2 / `both` modes are enabled in Phase 3, length validation must dispatch per `LayerMode`.

---

## 4. Novelty of the Idea

HelixLock uses biology as a **symbolic inspiration**, not literal bioinformatics ([Project_Execution_Plan.md §4.4](Project_Execution_Plan.md#L102-L107)). Its novelty comes from three simple improvements over standard DNA-based encryption:

1. **Secret, Key-Based Tables Instead of Fixed Public Tables:**
   - Most basic DNA crypto schemes use fixed mappings (like `00→A, 01→C, 10→G, 11→T` and the standard biological codon chart). Because everyone knows those tables, an attacker can easily reverse or analyze them.
   - In Layer 2, **all three tables (DNA, mRNA, and the 64-codon table) are shuffled using the secret key**, and every one of the 64 codons maps to a **unique** output (`64 → 64`, no duplicates). That makes it lossless and protects against known-plaintext attacks.

2. **Mixing Two Different Styles of Encryption:**
   - Layer 1 scrambles data at the **byte/block level** (128-bit blocks using XOR, XNOR, and bit shifts).
   - Layer 2 scrambles data in **2-bit and 6-bit (3-base codon) chunks**. Because 6-bit codons do not line up with 8-bit bytes, Layer 2 naturally breaks up Layer 1's byte boundaries and spreads changes further across the ciphertext.

3. **One Master Key Powers Everything:**
   - Even though Layer 1 and Layer 2 work completely differently, the user only needs **one key**. Layer 2 derives its own independent table shuffles from that same master key using separate HMAC-SHA256 labels.

---

## 5. Implementation Scope (Phase 2)

### 5.1 Pre-Implementation Design Decisions to Lock Down

Before writing code in `layer2/`, finalize these two format choices (referenced in [HelixLock_Build_Phases.md](HelixLock_Build_Phases.md#L144)):

1. **Layer 2 Ciphertext Output Representation (`bytes`):**
   - **Option A — Bit-Packed 6-Bit Codon Bytes (Recommended):** Map each of the 64 codons bijectively to a 6-bit integer `0..63` via the keyed codon S-box, pack every 4 codons (24 bits) into 3 raw bytes (with a minimal padding-length marker).
     - *Pros:* Compact (~same byte length as input, only +1–3 bytes alignment overhead), achieves full `[0..255]` byte distribution (~8 bits/byte Shannon entropy for Phase 4), and directly satisfies `bytes -> bytes` for `helixlock.encrypt` and file endpoints.
   - **Option B — 64-Symbol ASCII Protein String (`bytes`):** Map each codon to one of 64 printable ASCII symbols (e.g., URL-safe Base64 alphabet or amino-acid/extended symbols) and encode as ASCII `bytes`.
     - *Pros:* Human-inspectable symbolic "protein" output.
     - *Cons:* Expands ciphertext size by ~1.33× (`4/3` bytes per input byte) and caps byte-level Shannon entropy at $\log_2(64) = 6.0$ bits/byte unless subsequently packed.
   - *Recommendation:* Implement **Option A** as the binary output of `layer2_encrypt` / `layer2_decrypt`, while exposing `mrna_to_protein` / `protein_to_mrna` using the 64-symbol alphabet internally (or returning `(protein_str)` at the intermediate function level and packing/re-encoding at `layer2_encrypt`).

2. **Codon-Boundary Alignment Scheme:**
   - Input of `N` bytes produces `4N` bases. Append `p = (3 - (4N % 3)) % 3` padding bases (`p ∈ {0, 1, 2}`)—or prepend/append a deterministic 1-byte / 3-bit padding indicator—so the base count is always a multiple of 3 and `layer2_decrypt` strips padding unambiguously.

### 5.2 In-Scope Deliverables (Phase 2 Checklist)

| # | Deliverable | Details |
|---|---|---|
| 1 | **Keyed Table Generator (`layer2/tables.py`)** | Deterministic HMAC-SHA256 seeded Fisher–Yates shuffle generating: (a) 2-bit ↔ DNA base map, (b) DNA ↔ mRNA transcription map, (c) 64-entry codon ↔ symbol/6-bit S-box + exact inverse lookup dicts. |
| 2 | **DNA Stage (`layer2/dna.py`)** | `binary_to_dna(data: bytes, key: bytes) -> str` and exact inverse `dna_to_binary(dna_string: str, key: bytes) -> bytes`. |
| 3 | **mRNA Stage (`layer2/mrna.py`)** | `dna_to_mrna(dna_string: str, key: bytes) -> str` and exact inverse `mrna_to_dna(mrna_string: str, key: bytes) -> str`. |
| 4 | **Protein / Codon Stage (`layer2/protein.py`)** | `mrna_to_protein(mrna_string: str, key: bytes)` and `protein_to_mrna(protein_data, key: bytes)` with collision-free 64-entry bijection and codon-alignment handling. |
| 5 | **Layer 2 Pipeline (`layer2/cipher.py`)** | `layer2_encrypt(binary_data: bytes, key: bytes) -> bytes` and `layer2_decrypt(encoded_data: bytes, key: bytes) -> bytes`, matching Layer 1's input validation conventions (`TypeError` / `ValueError`). |
| 6 | **Unit Test Suite (`tests/test_layer2.py`)** | Round-trip tests across all 20+ Layer 1 test vectors (empty, 1 byte, 16 bytes, multi-block, UTF-8, high-entropy/random binary), table-bijection uniqueness tests (no duplicate bases or codon collisions), wrong-key failure tests, and invalid-input validation tests. |
| 7 | **Module Documentation (`layer2/README.md`)** | Specification of the three keyed tables, HMAC domain-separation contexts, codon padding rules, and quick-start examples. |

### 5.3 Out of Scope for Phase 2 (Deferred to Phases 3–5)

- **Chained `helixlock.encrypt` / `helixlock.decrypt` & CLI wrapper** → Phase 3 (Integration).
- **Enabling `LayerMode.layer2` / `LayerMode.both` in FastAPI (`api/`)** → Phase 3 (after Phase 2 passes independently).
- **Entropy, Avalanche, NPCR/UACI, and AES timing benchmarks** → Phase 4 (Evaluation).
- **Cloud storage upload/download & frontend UI wiring** → Phase 5 (Cloud Demo).
- **Dynamic per-block codon table rotation** (optional optimization if Phase 4 avalanche metrics require stronger cross-block diffusion) → Evaluate after Phase 3/4 baseline.

### 5.4 Exit Criteria (Phase 2 Done Definition)

Phase 2 is complete when:
1. `pytest tests/test_layer2.py` passes **100%** with zero skipped or relaxed assertions.
2. Bijection tests mathematically verify `len(set(table.values())) == len(table)` for all three keyed tables (sizes 4, 4, and 64).
3. Round-trip tests confirm `layer2_decrypt(layer2_encrypt(x, k), k) == x` for all inputs, including Layer 1's actual encrypted outputs (`layer1_encrypt(...)`) as a readiness check for Phase 3.
4. Wrong-key decryption raises `ValueError` or fails to recover the original plaintext.
5. `layer2/README.md` is committed and documents the table formats and keying scheme.
