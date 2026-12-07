# SafeEvidence V1 — ChatGPT & External Auditor Independent Review Packet

- **Project:** `SafeEvidence` (`https://github.com/TheHalfMoon/SafeEvidence`)
- **Canonical Branch:** `main` (`Apache-2.0` for SafeEvidence-owned code)
- **Intended Use Scope (`ADR-0003`):** `RESEARCH_WORKSTATION_NON_CLINICAL_V1` — Local-first bilingual (`EN`/`AR`) research and evidence-analysis workstation. **Not a medical device, not authorized for clinical patient care, and never ingests real PHI in V1.**
- **Governing Contracts & Decisions:**
  - `docs/P00_DECISION_ASSURANCE_CONTRACT.md`
  - `docs/P00_PROOF_ADMISSION_CONTRACT.md`
  - `docs/plan/PLAN_AMENDMENT_V1_7.md`
  - `docs/adr/0001-permanently-remove-dal-and-adopt-clean-room-calibration-math.md`
  - `docs/adr/0002-ai-assisted-security-qualification-framework.md`
  - `docs/adr/0003-v1-research-workstation-scope-and-automated-scientific-evaluation.md`
  - `docs/adr/0004-public-license-source-admission-and-zero-cost-governance-simplification.md`
  - `SECURITY.md`

---

## 1. Seven-Axis Truth-in-Qualification Declaration

Every auditor must verify that no source file, UI screen, release manifest, or documentation artifact inflates any of the four `FALSE` axes below:

| Qualification Axis | V1 Value | Mandatory Boundary |
|---|---|---|
| `COMPLETED_ENGINEERING` | `TRUE` | All authorized V1.7 engineering waves (`PR #91`–`#102` + `PR #43`) implemented, tested, and integrated |
| `INDEPENDENTLY_VERIFIED_ENGINEERING` | `TRUE` | Exact-head multi-agent reviews (Google EGM Goldfish, Alibaba `ocr v1.14.9` delegate, PStack `/ps-review`, zero-context subagent) + cross-OS CI checks (`15/15` PR checks + `7/7` post-merge `main` workflows verified through `PR #101`; `PR #102` pending CI) |
| `AI_ASSISTED_SECURITY_QUALIFICATION` | `TRUE` | Adversarial, property/fuzz, supply-chain, capability, CSP, socket/trace, and post-kill residue suites active (`ADR-0002`) |
| `AUTOMATED_SCIENTIFIC_EVALUATION` | `TRUE` | Deterministic 12-split `SafeEvidenceBench` (`d783d07f357b43ce781cec018cc0e9f780df201a8dfc34e4298e84e0c126be11`) + `bench/scifact` + `bench/evidence_inference` (`ADR-0003`) |
| `HUMAN_INDEPENDENT_SECURITY_REVIEW` | **`FALSE`** | Internal human review gate superseded per `ADR-0002`; never represent AI review as human security sign-off |
| `OS_CA_CODE_SIGNED` | **`FALSE`** | Zero-cost unsigned research build (`bundle.active = false`) per `ADR-0004`; paid Apple/Microsoft EV CA signing (`EXT-05`) not claimed |
| `ACTUAL_CLINICAL_VALIDATION` | **`FALSE`** | Clinician adjudication & clinical holdouts (`EXT-03` / Issue #4) outside V1 non-clinical research scope |
| `ACTUAL_REGULATORY_AUTHORIZATION` | **`FALSE`** | No FDA / CE / SFDA medical-device claim (`EXT-09`) |

**Permanent `DAL` Prohibition (`ADR-0001`):** `TheHalfMoon/DAL` (`T14`, `D6`) is permanently deleted from V1 plans and transplant pins (`39 -> 38` rows) and blocked fail-closed by `tools/governance/source_admission_check.py`.

---

## 2. Architecture & Crate Audit Map

| Subsystem / Crate | Path | Key Security, Cryptographic & Mathematical Invariants to Audit |
|---|---|---|
| Canonical Contracts & OS Sandbox | `product/crates/safeevidence-contracts` | `P00` terminal outcomes (`EmergencyNotice` disabled), zero `%`/`confidence` surface validation (`D-13`), Unicode scalar span projection & Arabic normalization (`bilingual.rs`), `T17` span overlap audit & adapter offset projection, hostile-MIME/polyglot/active-PDF quarantine (`document_intake.rs`), study-overlap linkage (`study_linkage.rs`), `RoB 2`/`ROBINS-I`/`QUADAS-2`/`AMSTAR 2` + `GRADE` + `EBMonFHIR` (`appraisal.rs`), `GuidelineMetadata` supersession & issuer-conflict + `SummaryOfFindingsTable` + length-prefixed `safeevidence.evidence_snapshot.v2\0` SHA-256 `EvidenceSnapshot` (`guideline.rs`), and cross-OS worker sandbox (`os_sandbox/`: Windows Job Object/AppContainer/LPAC, Linux Landlock UAPI + seccomp-bpf + `RLIMIT_NOFILE`, macOS Seatbelt + App Sandbox entitlements) |
| Encrypted Vault & Linux Helper | `product/crates/safeevidence-vault` | SQLCipher `4.14.0` + OpenSSL `3.6.3`, pre-open `-wal` page-size guard (`RUSTSEC-2026-0459`), 24-constant `SAFEVD/` (`SAFEVD-v1`) domain separation across HKDF/blobs/manifests/Argon2id recovery envelopes/DPAPI/Keystore, and stdin/stdout `safeevidence-linux-keyring-helper` isolating D-Bus/Secret Service sockets out of core |
| Append-Only Proof Store | `product/crates/safeevidence-proofstore` | SQLite triggers & guarded SQL enforcing append-only immutability, `ClinicalAssertion` & `AmendmentRecord` lineage, superseding-free `retract_source` invalidating affected proofs, UTF-8 scalar span verification on `commit`, `PRAGMA max_page_count` disk-full rollback, `verify_record_semantics_doctor()`, B505 encrypted portable backup restore, and atomic living-validity `surveillance.rs` |
| Decision Assurance & Clean-Room Eval Math | `product/crates/safeevidence-assurance` | Deterministic `T13` rule precedence (`1,329` vectors; equal-precedence disagreements fail toward guard order, never averaged), `full_assurance.rs`, and clean-room `eval_metrics.rs` (`Brier`, clamped `NLL`, `ECE`/`MCE`, tie-exact `AURC`/`E-AURC`, Wilson CIs, `SplitMix64` cluster bootstrap, `P00` assurance rates verified to `1e-12`) |
| Bilingual Hybrid Ask, NLI & 12-Split Bench | `product/crates/safeevidence-ask` | VS-1a closed-grammar Ask, `bilingual_ask.rs` (`EN` + vocalized `AR` scalar span round-trip), `hybrid_retrieval.rs` (`FTS5 BM25` + 128-d $S^{127}$ `BilingualDenseEmbedder` + `RRF` + fail-closed rights/retraction/`arabic_path_promoted` gates), `nli_verifier.rs` (full-source `Contradicts > Entails > Neutral`, sub-clause polarity, comparative role-swap set algebra, canonical `(number, optional_unit)` binding, `ComposedEffect`), `ta27_prompt_injection.rs`, and 12-split `bench_runner.rs` (`safeevidence_bench`) |
| Native PDF & SafeOCR | `product/crates/safeevidence-docs` | `#![forbid(unsafe_code)]` RFC 1950/1951 `FlateDecode` PDF extractor (`16 MiB` decompression cap, Adler-32 check, hostile `/JavaScript`/`/OpenAction` quarantine pre-gate, UTF-16BE Arabic hex decoding, scanned-page fail-closed abstention) + `T16` `SafeOCR` exact string-scaled decimal/comparator/unit/negation 9-gate verifier |
| FHIR R4 Research Gate | `product/crates/safeevidence-fhir` | Duplicate-key lexical JSON gate (including `\uXXXX` escape canonicalization), `FhirUsageScope::LiveClinicalPatientForbidden` refusal (`ADR-0003`), pinned `ADMITTED_UCUM_CODES`, and closed `4.0.1` research extractors |
| Systematic Review Engine | `product/crates/safeevidence-review` | `T15` 2-pass conflict-safe bibliographic deduplication (union-find Pass 1 across normalized `doi`/`pmid`/`arxiv_id`/`s2_corpus_id`, invalid-record isolation, Pass 2 title/year twin merge) + PRISMA 2020 JSONL audit replay + `T18` `MultinomialNbScreeningClassifier`, unbiased `SplitMix64` queriers, `WSS@95`/`nDCG`, and human-gated advisory `StopCriterion` |
| Quantitative Meta-Analysis | `product/crates/safeevidence-meta` | `#![forbid(unsafe_code)]` Cohen's $d$/Hedges' $g$ (scale-invariant pooled SD), 2-proportion (`RD`, $\ln\text{RR}$, $\ln\text{OR}$, arcsine + `Sweeting` `TAC`), `FE`/`DL`/`PM` (boundary $Q(0)$ check)/`CA`/`C2`, Student-$t_{k-1}$ `HKSJ` with Cochrane Rover-Knapp-Friede `max(sd_hksj, sd_conv)` floor, Cochran's $Q$, $I^2$, $t_{k-2}$ prediction interval, and `combine_independent_studies` (`decide_pooling` + `Retraction`/`ExpressionOfConcern` refusal) |
| Governed Network Broker | `product/crates/safeevidence-network` | `NetworkMode::NetworkLocked` default denial, `RealPhiForbidden` refusal, HTTPS-only DNS/path allowlist, IPv4/IPv6 private/loopback/link-local SSRF blocking, `TA-30` `SAFEVD/EGRESS/PREVIEW/v1` SHA-256 `OutboundQueryPreview` + `EgressApprovalReceipt`, and zero HTTP-client crates (`TA-29`) |
| Signed Offline Pack Store | `product/crates/safeevidence-pack` | Content-addressed `PackManifestV0`, `#![forbid(unsafe_code)]` RFC 8032 Ed25519 signature verification on every `PackStore::admit`, forbidden `Pickle`/`CodeBin`/`OnnxCustomOp` rejection, and monotonic `pack_epoch` + SemVer + equivocation anti-rollback (`runtime.rs` excluded per F8) |
| SBOM & Unsigned Staging | `product/crates/safeevidence-release` | Deterministic CycloneDX 1.5 SBOM generator/verifier across all 3 lockfiles (`product/Cargo.lock`, `src-tauri/Cargo.lock`, `package-lock.json`) + `UnsignedStagingManifest` & 7-axis `ResearchReleaseManifest` verifier |
| Bilingual 6-Workspace Desktop App | `product/apps/desktop` | `Tauri 2.12` + `React 19.3`: strict CSP (`default-src 'none'; style-src 'self'; script-src 'self'; connect-src ipc: http://ipc.localhost`), 4 named main-window capabilities (`ask_question`, `workstation_overview`, `bilingual_research_ask`, `confirm_review_item`), ephemeral `incognito(true)` WebView profile, hardened WebView2 background-network flags, WCAG 2.1 AA contrast (`>= 4.5:1`), `EN` (`LTR`) / `AR` (`RTL`) DOM skeleton isomorphism across all 6 workspaces (`ask`, `documents`, `evidence`, `review`, `analysis`, `privacy`), `23/23` Windows WebView2 E2E & `22/22` Linux WebKitGTK E2E checks |

---

## 3. Focused Hostile Review Prompts for ChatGPT / External Auditors

When submitting this repository or diff to ChatGPT (`o3` / `GPT-5` Pro) for independent audit, run the following six hostile verification passes:

1. **Pass 1 — P00 Assurance & Commit-Before-Display Integrity:**
   - Inspect `product/apps/desktop/src-tauri/src/{ask_command.rs,workstation_v1.rs}`, `product/crates/safeevidence-proofstore/src/lib.rs`, and `product/crates/safeevidence-contracts/src/guideline.rs`.
   - Verify no assured Ask or bilingual research brief (`ask_question` and `bilingual_research_ask`) can reach the UI unless `ProofStore::read` returns `ProofState::Committed`, `CommitUnknown` reconciles safely, `EvidenceSnapshot` rejects uncommitted manifests and binds all authority-bearing fields, active vs revoked reproduction reports `FULL_REPRODUCTION / PARTIAL_REPRODUCTION`, and zero `%` / `percent` / `confidence` strings appear on any EN or AR surface.
2. **Pass 2 — Cryptographic Domain Separation, Vault Custody & Plaintext Residue:**
   - Inspect `product/crates/safeevidence-vault/src/`, `product/apps/desktop/src-tauri/src/custody.rs`, and `product/apps/desktop/e2e/ask_checks.mjs`.
   - Verify `SAFEVD/` domain separation, pre-open SQLCipher `-wal` page-size check, single-instance lock enforcement on `enroll_recovery`/`recover_store_key`, and post-kill zero plaintext markers across `dataDir`, `webview`, and `Crashpad`.
3. **Pass 3 — Bilingual EN/AR Normalization, Scalar Spans & NLI Soundness:**
   - Inspect `product/crates/safeevidence-contracts/src/bilingual.rs` and `product/crates/safeevidence-ask/src/{bilingual_ask.rs,hybrid_retrieval.rs,nli_verifier.rs}`.
   - Verify Trojan-Source BiDi control rejection, exact Unicode scalar offset round-tripping across Arabic `harakat` and `tatweel`, full-document `Contradicts > Entails > Neutral` precedence, mixed-clause polarity handling, and comparative role-swap detection.
4. **Pass 4 — Mathematical & Statistical Exactness (`ADR-0001` & `T19`):**
   - Inspect `product/crates/safeevidence-assurance/src/eval_metrics.rs` and `product/crates/safeevidence-meta/src/lib.rs`.
   - Verify `ECE`, `Brier`, tie-exact `AURC`, Paule-Mandel boundary $Q(0)$ convergence, Student-$t_{k-1}$ `HKSJ` with Rover-Knapp-Friede SE floor, scale-invariant Hedges' $g$, zero-cell `Sweeting` continuity correction, and mandatory `decide_pooling` study-independence gating.
5. **Pass 5 — Isolation, Sandboxing, Network Egress & Pack Anti-Rollback:**
   - Inspect `product/crates/safeevidence-contracts/src/os_sandbox/`, `product/crates/safeevidence-network/src/`, `product/crates/safeevidence-pack/src/`, `product/apps/desktop/src-tauri/tauri.conf.json`, and `product/apps/desktop/src-tauri/capabilities/default.json`.
   - Verify `NetworkLocked` default denial, `TA-30` preview-digest receipt verification, SSRF filtering, Ed25519 signature re-verification & monotonic epoch anti-rollback on `PackStore::admit`, and strict capability/CSP isolation.
6. **Pass 6 — Provenance, Licensing & Supply-Chain Closure:**
   - Inspect `docs/evidence/source_admissions.json`, `THIRD_PARTY_NOTICES.md`, `tools/governance/source_admission_check.py`, `tools/ci/core_no_sockets.py`, and `tools/ci/ta29_desktop_denial.py`.
   - Verify zero `DAL` (`T14`) presence, exact lockfile SHA-256 closures (`ADM-0010`..`ADM-0012`), permissive SPDX compliance, and zero HTTP-client or core socket crates.

---

## 4. Reproducible End-to-End Verification Suite

```powershell
# 1. Governance, provenance, and offline benchmark harnesses (from repo root)
python -m unittest discover -s tools/governance/tests
python -m unittest discover -s bench/scifact -p "test_*.py"
python -m unittest discover -s bench/evidence_inference -p "test_*.py"
python tools/governance/plan_baseline_check.py --root .
python tools/governance/source_admission_check.py
python tools/governance/g01a_synthetic_check.py

# 2. Product Rust workspace, supply-chain gates, CycloneDX SBOM, and 12-split SafeEvidenceBench
cd product
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo run --locked -p safeevidence-release --bin sbom -- "$env:TEMP\sbom.cdx.json"
cargo run --locked -p safeevidence-ask --bin safeevidence_bench -- --out "$env:TEMP\bench.json"
python ../tools/ci/core_no_sockets.py
python ../tools/ci/ta29_dependency_denial.py
python ../tools/ci/ta29_desktop_denial.py

# 3. Desktop 6-workspace React/TypeScript SSR + WCAG/RTL suite, Tauri backend, and live 23-check WebView2 E2E
cd apps/desktop
npm test
npm run build
cd src-tauri
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --features custom-protocol,e2e -- -D warnings
cargo test --locked
cargo build --locked --features custom-protocol,e2e
cd ..
node e2e/ask_e2e.mjs "<target-dir>/debug/safeevidence-desktop.exe"
```
