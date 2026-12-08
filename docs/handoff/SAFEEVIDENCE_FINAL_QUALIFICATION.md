# SafeEvidence Final Engineering Qualification Dossier

Status: `V1_RESEARCH_WORKSTATION_ENGINEERING_COMPLETE` (`plan-v1.7` Founder Directive Enacted; 7-Axis Qualification Model)
Date: `2026-11-27`
Repository: `https://github.com/TheHalfMoon/SafeEvidence` (`Apache-2.0` for SafeEvidence-owned code)
Canonical branch: `main`
Recovered baseline SHA: `5ccecd7688f1d10fa8474a697d6b6670d8eafec8` (`2026-11-09`)
Verified `main` SHA: `0484bb608febfac09d67fa513675b07c4411034f` (`2026-12-07`, merge of Wave 5 `PR #102`, reviewed head `94ed14b799a00baed0fbbce0564c41fac9eefcd1`; `15/15` PR checks and `7/7` post-merge `main` workflows `success`)
Authorized development workstation: Windows 11 PC (`C:\Users\Shehr\.gemini\antigravity\scratch\SafeEvidence`) under explicit user override (`"use this pc , dont use mac"`), paired with hosted Ubuntu, Windows, and macOS GitHub Actions checks.

---

## 1. Executive Qualification Statement

Under the 2026-11-27 Founder Directive (`docs/plan/PLAN_AMENDMENT_V1_7.md`, `ADR-0001`..`ADR-0004`), SafeEvidence V1 is completed and qualified as a **zero-cost, local-first Bilingual (`EN`/`AR`) Research and Evidence-Analysis Workstation (`RESEARCH_WORKSTATION_NON_CLINICAL_V1`)**:
1. **Permanent Removal of `DAL` (`ADR-0001`):** Private `TheHalfMoon/DAL` (`T14`, `D6`) is permanently deleted from V1 plans and pins (`39 -> 38` packets in `source_transplant_pins_2026-10-19.json`), banned fail-closed in `source_admission_check.py`, and replaced by clean-room Rust calibration, `ECE`/`MCE`, tie-exact `AURC`/`E-AURC`, Wilson/cluster-bootstrap CIs, and `P00` assurance metrics (`safeevidence-assurance/src/eval_metrics.rs`, verified to `1e-12` analytical precision).
2. **Independent AI-Assisted Security Qualification (`ADR-0002`):** Mandatory internal human review (`EXT-06`, `D12`) is superseded by multi-agent independent review (`Google EGM` Goldfish, Alibaba `ocr v1.14.4` delegate, PStack `/ps-review`, zero-context subagent verifiers, and `docs/reviews/CHATGPT_INDEPENDENT_REVIEW_PACKET_V1.md`), deterministic property/fuzz suites, static/supply-chain/adversarial/E2E gates, and exact-head verification, while truthfully preserving `HUMAN_INDEPENDENT_SECURITY_REVIEW = FALSE`.
3. **V1 Research Scope & Automated Scientific Evaluation (`ADR-0003`):** V1 research qualification uses automated reproducible `SafeEvidenceBench` (`12/12` splits `PASS`, `d783d07f357b43ce781cec018cc0e9f780df201a8dfc34e4298e84e0c126be11`), `bench/scifact` (`ADM-0030` `T27`), and `bench/evidence_inference` (`ADM-0032` `T28`), while patient-specific CDS (`WP-21`), PHI, clinical validation (`ACTUAL_CLINICAL_VALIDATION = FALSE`), and medical-device claims (`ACTUAL_REGULATORY_AUTHORIZATION = FALSE`) remain strictly outside V1 scope.
4. **Permissive Public-License Reuse & Zero-Cost Release Boundary (`ADR-0004`):** Verified `Apache-2.0`, `MIT`, and `BSD-3-Clause` components (`ADM-0015`..`ADM-0022`, `ADM-0030`, `ADM-0032`) are cleanly adapted in `#![forbid(unsafe_code)]` Rust with `619` CycloneDX 1.5 SBOM components (`TA-02`), while paid OS CA code-signing (`OS_CA_CODE_SIGNED = FALSE`, `EXT-05`) remains truthfully unclaimed.

---

## 2. Seven-Axis V1 Qualification Status (`plan-v1.7`)

| Qualification Axis | Status | Governing Authority & Boundary |
|---|---|---|
| `COMPLETED_ENGINEERING` | `V1_RESEARCH_WORKSTATION_COMPLETE` | PRs `#91`–`#101` (`ba1db09b`) and `PR #43` (`3dda4794`) merged; Wave 5 (`PR #102`) completes the interactive 6-workspace bilingual (`EN`/`AR`) desktop workstation, `23/23` Win & `22/22` Linux E2E checks, and `CHATGPT_INDEPENDENT_REVIEW_PACKET_V1.md` |
| `INDEPENDENTLY_VERIFIED_ENGINEERING` | `VERIFIED_THROUGH_PR_102` | Multi-agent AI reviews at exact head `94ed14b7` + `15/15` PR checks + `7/7` post-merge `main` workflows on `0484bb60` (§7) |
| `AI_ASSISTED_SECURITY_QUALIFICATION` | `ACTIVE` (`HUMAN_INDEPENDENT_SECURITY_REVIEW = FALSE`) | `docs/decisions/AI_ASSISTED_SECURITY_QUALIFICATION_FRAMEWORK_2026-11-27.md` (`ADR-0002`), `SECURITY.md` (`PR #43`), and `docs/reviews/CHATGPT_INDEPENDENT_REVIEW_PACKET_V1.md` |
| `AUTOMATED_SCIENTIFIC_EVALUATION` | `ACTIVE` (`12/12` splits `PASS`, `d783d07f...`) | `docs/decisions/V1_RESEARCH_INTENDED_USE_CHARTER_2026-11-27.md` (`ADR-0003`) |
| `RESEARCH_RELEASE_QUALIFICATION` | `STAGING_AND_7AXIS_VERIFIER_ACTIVE` (`OS_CA_CODE_SIGNED = FALSE`) | `safeevidence-release/src/staging.rs` (`UnsignedStagingManifest` + `ResearchReleaseManifest`; `ADR-0003`, `ADR-0004`) |
| `ACTUAL_CLINICAL_VALIDATION` | `FALSE` | Out of V1 research scope (`EXT-03` -- [Issue #4](https://github.com/TheHalfMoon/SafeEvidence/issues/4)) |
| `ACTUAL_REGULATORY_AUTHORIZATION` | `FALSE` | Out of V1 research scope (`EXT-09` -- non-clinical research workstation only) |

---

## 3. Integrated Pull Request Lineage (`5ccecd7` -> `main`)

| PR | Title / Engineering Deliverables | Head SHA | Merge SHA | Hosted CI |
|---|---|---|---|---|
| [#91](https://github.com/TheHalfMoon/SafeEvidence/pull/91) | **M0 Admission, SBOM & SQLCipher WAL Guard:** `ADM-0010`..`ADM-0012` 3-lockfile closure checks, `613`-component CycloneDX 1.5 SBOM (`TA-02`), `RUSTSEC-2026-0459` pre-open `-wal` guard, `T01` proposal/confidence gates (`TA-04`), `T30` `tool_audit.py` | `37e757b84f812b698cbc030b53384a792df7ac5b` | `e08684d824cf20cd737dc0353cc0860582991ce7` | `15/15 PASS` |
| [#92](https://github.com/TheHalfMoon/SafeEvidence/pull/92) | **M0 Vault Cryptographic Domain Separation & Durability:** 24-constant `SAFEVD/` (`SAFEVD-v1`) domain separation, desktop store-key isolation, `open_existing` 8-point kill/contention/snapshot durability | `3fa3ffc26cee77154d541370a6a54ca08946a30f` | `82df2cdf398a5b1bda52dd5119c5249fd72df796` | `15/15 PASS` |
| [#93](https://github.com/TheHalfMoon/SafeEvidence/pull/93) | **M1 VS-1a Ask Lineage, Proof Reconciliation & Exit Reviews:** `plan-v1.3` `ClinicalAssertion` lineage, superseding-free `retract_source`, `CommitUnknown` reconciliation, `17/17` Win & `16/16` Linux E2E | `45921e7a57a102ecf049fff03ddad263c8e67a07` | `bd22f0abf3df19bddf137b6ba462d6fa46c10ecf` | `15/15 PASS` |
| [#94](https://github.com/TheHalfMoon/SafeEvidence/pull/94) | **M2 Evidence V1 Greenfield Subsystems:** `study_linkage.rs` (`TA-07`), `appraisal.rs` (`TA-12`), `bilingual.rs` + `bilingual_ask.rs` (`TA-08`), `overlay.rs` + `surveillance.rs` (`TA-06`, `TA-19`), `bench/ta09_hard/` (`TA-09`), `perturbation.rs` (`TA-10`/`TA-11`) | `457d60e40436648be0ea6f9a9631827a2d9231e9` | `55ce7276c6460b63c358b7620546549e8dfb1e92` | `15/15 PASS` |
| [#95](https://github.com/TheHalfMoon/SafeEvidence/pull/95) | **M3/M4 Protocol Extraction, Bilingual Workstation, SafeEvidenceBench & TA-M0 Baseline:** `review_protocol.rs` (`TA-17`), bilingual desktop shell (`WP-18`/`WP-19`), `SafeEvidenceBench` (`TA-23`), `TA-M0` baseline | `66224e134c6d02ec6594c680bb542d7c8092d290` | `69fea4c32eaa1384e5305e425fa1076e4b630d94` | `15/15 PASS` (+ `7/7` post-merge) |
| [#96](https://github.com/TheHalfMoon/SafeEvidence/pull/96) | **V1 Gate Audit, Pin Verification & Candidate Admissions:** `V1_GATE_AND_ADMISSION_AUDIT_2026-11-27.md`, candidate rows `ADM-0013`..`ADM-0041`, `ADM-0004` `T17` D2 binding | `212e097aa645175321a16767bacfa16989173c10` | `12d9d583b472afdf609e85d3899e879d17602e5a` | `15/15 PASS` (+ `7/7` post-merge) |
| [#97](https://github.com/TheHalfMoon/SafeEvidence/pull/97) | **T17 Span Audit/Projection, T12 Privacy/Hostile-MIME, TA-05 Disk-Full & Key-Loss/Backup Recovery:** `span_audit.rs`, `offset_projection.rs`, `document_intake.rs`, `PRAGMA max_page_count` disk-full rollback, Argon2id key-loss recovery, B505 backup restore | `962b2e9518ed4ec911748a49f884a76b7000675b` | `caab864ee2ea0520f922c4646a883b38e0ac02e7` | `15/15 PASS` (+ `7/7` post-merge) |
| [#98](https://github.com/TheHalfMoon/SafeEvidence/pull/98) | **TA-27 Adversarial Injection, 7-Split SafeEvidenceBench, 5-View RTL SSR Snapshots, Clipboard/Crashpad E2E & Unsigned Staging** | `60e462a58707a16866c90328b0526405f1c31778` | `ccbea102f8fb159da26372d176c41173f5b7351a` | `15/15 PASS` (+ `7/7` post-merge) |
| [#99](https://github.com/TheHalfMoon/SafeEvidence/pull/99) | **Wave 1 (`plan-v1.7`): Permanent DAL Removal, Clean-Room Calibration/AURC/ECE (`TA-13`), 8-Split SafeEvidenceBench & 6 Property/Fuzz Suites** | `82789a21f40485ee2abbd39007eb56ea34e99c12` | `cc7d8d8a85deefa17990b9ff5f65b20723d1cc59` | `15/15 PASS` (+ `7/7` post-merge) |
| [#43](https://github.com/TheHalfMoon/SafeEvidence/pull/43) | **Wave 2: Security Policy (`SECURITY.md`) & GitHub Governance Reconciliation (`#3`, `#4`, `#5`, `#17`)** | `7fd024189d187e641cb562129d2bd858a7609e6f` | `3dda47947cffa9c0231f79133a5eea36e6792e4b` | `15/15 PASS` (+ `7/7` post-merge) |
| [#100](https://github.com/TheHalfMoon/SafeEvidence/pull/100) | **Wave 3: Cross-OS Sandbox (`T10`), Network Broker (`T05`), Signed Pack Store (`T07`), Native PDF & SafeOCR (`T16`), FHIR R4 (`T09`) & 9-Split SafeEvidenceBench** | `6fbd47439c11e928628326daeb380a010df141be` | `a55ebf8b5a5e680105e42be68c9dc514ff258187` | `15/15 PASS` (+ `7/7` post-merge) |
| [#101](https://github.com/TheHalfMoon/SafeEvidence/pull/101) | **Wave 4: Hybrid Bilingual Retrieval, NLI/Guidelines/Snapshots, Systematic Review (`T15`+`T18`), Meta-Analysis (`T19`), `SciFact`/`Evidence Inference` Harnesses & 12-Split SafeEvidenceBench** | `803916d72a1d8ac0db763e26937f1c6f6746adc8` | `ba1db09b01b3f74e682c1ac0f2a217e99954db55` | `15/15 PASS` (+ `7/7` post-merge) |
| [#102](https://github.com/TheHalfMoon/SafeEvidence/pull/102) | **Wave 5: Interactive 6-Workspace Bilingual (`EN`/`AR` + `RTL`) Desktop Research Workstation, `23/23` Win & `22/22` Linux E2E, ChatGPT Independent Review Packet & Final Qualification Reconciliation** | `94ed14b799a00baed0fbbce0564c41fac9eefcd1` | `0484bb608febfac09d67fa513675b07c4411034f` | `15/15 PASS` (+ `7/7` post-merge) |

---

## 4. Complete Acceptance-Matrix (`TA-01` .. `TA-30`, `TA-M0`) Disposition

| Row | Target | Disposition | Verified Evidence / Scope Boundary |
|---|---|---|---|
| `TA-01` | Admission schema & pin integrity | `TESTED_PASSED` | `source_admission_check.py`, `p01_candidate_integrity.py`, `210` Python governance tests (`ADM-0001`..`ADM-0041`; `T14` permanently banned) |
| `TA-02` | CycloneDX 1.5 SBOM & notices | `TESTED_PASSED` | `safeevidence-release` (`619` components across 3 lockfiles) + `THIRD_PARTY_NOTICES.md` |
| `TA-03` | Fresh-checkout offline reproducibility | `TESTED_PASSED` (`plan-v1.2`) | `product-ci.yml` (`fmt`, `clippy -D warnings`, `test --locked`, `deny check`) on Ubuntu, Windows, macOS |
| `TA-04` | Canonical contracts, no coercion, spans, study independence | `TESTED_PASSED` | `safeevidence-contracts` (`span_audit.rs`, `offset_projection.rs`, `guideline.rs`) + `safeevidence-proofstore` vault immutability/lineage + `verify_record_semantics_doctor()` |
| `TA-05` | Vault durability & plaintext residue | `TESTED_PASSED` (V1 research scope; `EXT-03` PHI outside V1) | `domain_separation.rs`, `proof_commit.rs`, `ta05_diskfull_and_recovery.rs` (`PRAGMA max_page_count` disk-full rollback, B505 backup restore), `custody.rs` (`SAFEVD/RECOVERY/ENVELOPE/v1` Argon2id recovery), `ADM-0007` `privacy_probes_032` & `vault_privacy_023` |
| `TA-06` | Corpus replay, signed packs & rights filtering | `TESTED_PASSED` (V1 research scope) | `overlay.rs` + `safeevidence-pack` (`ADM-0016` `T07` Ed25519 signature + monotonic epoch anti-rollback) + `EvidenceSnapshot` (`FullReproduction` vs `PartialReproduction`) |
| `TA-07` | Study-level deduplication & overlap | `TESTED_PASSED` | `study_linkage.rs` + `safeevidence-review::dedupe` (`ADM-0019` `T15` 2-pass conflict-safe dedupe) + `safeevidence-meta::combine_independent_studies` (`decide_pooling`) |
| `TA-08` | Arabic/English offsets & parallel recall | `TESTED_PASSED` (V1 research scope) | `bilingual.rs` + `offset_projection.rs` + `bilingual_ask.rs` + `hybrid_retrieval.rs` + `ta08_arabic_spans.rs` + live desktop `bilingual_research_ask` vocalized Arabic `<mark>` span jump |
| `TA-09` | Hybrid retrieval, RRF & funnel parity | `TESTED_PASSED` (V1 research scope) | `bench/ta09/` + `bench/ta09_hard/` + `hybrid_retrieval.rs` (`BM25 + 128-d Dense -> RRF -> PICO Cross-Rerank`, `ta09_hybrid_retrieval.rs`, `ta09-hybrid-bilingual-rrf` split) |
| `TA-10` | Claim support & NLI verification | `TESTED_PASSED` (V1 research scope) | `perturbation.rs` + `nli_verifier.rs` (`ta10_nli_and_guidelines.rs`, full-source `Contradicts > Entails > Neutral`, clause polarity, role-swap, unit-bound numbers) + `bench/scifact/` (`ADM-0030` `T27`) |
| `TA-11` | PICO applicability mismatch | `TESTED_PASSED` | `evaluate_pico_applicability` + `parse_extended_pico_question` + Ask typed `ReasonCode` exclusions |
| `TA-12` | Appraisal structures, GRADE SoF & EBMonFHIR | `TESTED_PASSED` | `appraisal.rs` + `guideline.rs` (`SummaryOfFindingsTable`, `GuidelineMetadata` supersession & issuer conflict, human confirmation gate, `EBMonFHIR` JSON crosswalk) |
| `TA-13` | Assurance determinism, clean-room calibration/AURC/ECE & zero UI percentage | `TESTED_PASSED` (`ADR-0001`) | `safeevidence-assurance` (`1,329` `T13` vectors + `full_assurance.rs` + clean-room `eval_metrics.rs` verified to `1e-12` analytical parity & 1,000-trial property suite); zero `%`/`confidence` on all EN/AR UI surfaces |
| `TA-14` | Atomic proof admission, fault withholding & snapshots | `TESTED_PASSED` (V1 research scope) | `answer_faults.rs`, `proof_commit.rs`, `ask_command.rs` (`CommitUnknown` reconciliation), `guideline.rs` (`EvidenceSnapshot` `ProofState::Committed` gate) |
| `TA-15` | Native PDF extraction & SafeOCR verification | `TESTED_PASSED` (V1 research scope) | `safeevidence-docs` (`native_pdf.rs` `FlateDecode` EN/AR extractor + hostile `/JavaScript` quarantine + scanned-page abstention + `ADM-0020` `T16` 9-gate `SafeOCR` verifier) + desktop `Documents & OCR` workspace |
| `TA-16` | PRISMA 2020 screening replay & ASReview WSS@95 | `TESTED_PASSED` | `safeevidence-review` (`ADM-0019` `T15` PRISMA 2020 JSONL replay + `ADM-0021` `T18` `MultinomialNbScreeningClassifier`, `WSS@95 >= 0.80`, `nDCG`, human-gated `StopCriterion`, `ta16-systematic-review-prisma-asreview` split) |
| `TA-17` | Quote-anchored structured extraction | `TESTED_PASSED` (V1 research scope) | `StructuredEffectExtraction` + interactive `confirm_review_item` desktop confirmation + `bench/evidence_inference/` (`ADM-0032` `T28` PICO span & 3-class macro-F1 harness) |
| `TA-18` | Meta-analysis pooling & overlap refusal | `TESTED_PASSED` | `safeevidence-meta` (`ADM-0022` `T19` Hedges' $g$, 2-proportion + `Sweeting` `TAC`, `DL`/`PM`, Student-$t_{k-1}$ `HKSJ` with Rover-Knapp-Friede SE floor, $Q$, $I^2$, prediction interval, `combine_independent_studies` overlap/retraction refusal, `ta18-meta-analysis-pooling` split) |
| `TA-19` | Living validity updates & alerts | `TESTED_PASSED` (local research scope) | `surveillance.rs` + `ta06_ta19_validity_overlay.rs` (single-cycle cause-named alert, atomic SQLite batch, unchanged historical proof bytes) |
| `TA-20` | Desktop 6-workspace E2E journey & shell checklist | `TESTED_PASSED` (V1 research scope) | `e2e/ask_checks.mjs` (`23/23` Windows WebView2 E2E & `22/22` Ubuntu WebKitGTK E2E across all 6 workspaces, interactive review confirmation, vocalized Arabic hybrid query + `<mark>` jump, CSP, capability refusal, clipboard non-exposure, restart durability, post-kill `webview`/`dataDir`/`Crashpad` zero-residue) |
| `TA-21` | No silent network egress & governed broker | `TESTED_PASSED` (V1 research scope) | `safeevidence-network` (`ADM-0015` `T05` `NetworkLocked` default denial + SSRF IPv4/IPv6 filter) + Linux `strace -ff` + Windows `netstat`/port-80 0-byte E2E captures |
| `TA-22` | Accessibility & RTL DOM isomorphism | `TESTED_PASSED` (V1 research scope) | `accessibility-rtl.test.ts` (WCAG 2.1 AA `>= 4.5:1` contrast) + `rtl-snapshots.test.ts` (deterministic `EN`/`AR` structural DOM isomorphism across all 6 workspaces & 10 scenarios) + live RTL E2E keyboard checks |
| `TA-23` | `SafeEvidenceBench` reproducibility | `TESTED_PASSED` (`12/12` splits `PASS`) | `safeevidence_bench` (`d783d07f357b43ce781cec018cc0e9f780df201a8dfc34e4298e84e0c126be11`) bit-identical across runs with zero `DAL` or `confidence` tokens |
| `TA-24` | FHIR R4 research interchange (non-clinical per `ADR-0003`) | `TESTED_PASSED` (V1 research scope; live clinical patient context forbidden) | `safeevidence-fhir` (`ADM-0017` `T09` duplicate-key lexical gate, `ADMITTED_UCUM_CODES`, closed `4.0.1` research extractors, `LiveClinicalPatientForbidden` refusal; real patient CDS `EXT-03` outside V1) |
| `TA-25` | Mobile offline shell | `DEFERRED_OUTSIDE_DESKTOP_V1` | Gated on mobile target HTTP-client tree isolation (`EGM V5`: `reqwest`/`hyper` in Tauri mobile targets) |
| `TA-26` | Cross-OS worker sandboxing | `TESTED_PASSED` (`ReadyBaseMeasured` across Windows, Linux, macOS) | `safeevidence-contracts::os_sandbox` (`ADM-0018` `T10`: Windows Job Object/AppContainer/LPAC, Linux Landlock UAPI + seccomp-bpf + `RLIMIT_NOFILE`, macOS Seatbelt + App Sandbox entitlements; paid macOS CA signing `OS_CA_CODE_SIGNED = FALSE` per `ADR-0004`) |
| `TA-27` | Prompt-injection immunity | `TESTED_PASSED` (V1 deterministic scope) | `ta27_prompt_injection.rs` + `ta27-prompt-injection` bench split |
| `TA-28` | Unsigned research staging & signed pack anti-rollback | `TESTED_PASSED` (zero-cost V1 scope; `OS_CA_CODE_SIGNED = FALSE`) | `safeevidence-pack` (`ADM-0016` `T07` Ed25519 signature + monotonic epoch anti-rollback) + `safeevidence-release/src/staging.rs` (`UnsignedStagingManifest` + `ResearchReleaseManifest`; paid OS CA installer signing `EXT-05` outside zero-cost V1) |
| `TA-29` | Dependency-tree HTTP/model/socket denial | `TESTED_PASSED` | `ta29_dependency_denial.py` (`160` pkgs), `core_no_sockets.py` (`80`/`62`/`66` pkgs), `ta29_desktop_denial.py` (`250`/`263`/`238` pkgs), and `deny.toml` |
| `TA-30` | Outbound-query disclosure & approval receipt (`P00 D7`) | `TESTED_PASSED` | `surveillance.rs` + `safeevidence-network::build_outbound_query_preview` (`SAFEVD/EGRESS/PREVIEW/v1` SHA-256 `OutboundQueryPreview` + `EgressApprovalReceipt` verified before `EvidenceUpdateOnly` dispatch) |
| `TA-M0` | Reference-machine runtime budgets | `TESTED_PASSED` | `docs/RUNTIME_BUDGET_BASELINE_2026-11-26.md` (`14.00 MiB` release exe, `2.50 s` cold start, `3.8 ms` `p50` warm Ask, `25.58 MiB` host RSS) |

---

## 5. Reproducible Verification Commands

From the repository root (`SafeEvidence/`):

```powershell
# 1. Governance, freeze, admission, benchmark harnesses, and G01a stdlib baseline checks
python -m unittest discover -s tools/governance/tests -v
python -m unittest discover -s bench/scifact -p "test_*.py" -v
python -m unittest discover -s bench/evidence_inference -p "test_*.py" -v
python tools/governance/plan_baseline_check.py --root .
python tools/governance/p01_preentry_check.py
python tools/governance/p01_candidate_integrity.py
python tools/governance/source_admission_check.py
python tools/governance/g01a_synthetic_check.py
cargo test --offline --locked --all-targets

# 2. Product Rust workspace, supply-chain, SBOM, and 12-split SafeEvidenceBench (from product/)
cd product
cargo fmt --all -- --check
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo test --offline --locked --workspace
cargo run --offline --locked -p safeevidence-release --bin sbom -- "$env:TEMP\sbom.cdx.json"
cargo run --offline --locked -p safeevidence-ask --bin safeevidence_bench -- --out "$env:TEMP\bench.json"
python ../tools/ci/ta29_dependency_denial.py
python ../tools/ci/core_no_sockets.py
python ../tools/ci/ta29_desktop_denial.py

# 3. Desktop 6-workspace frontend, Tauri backend, and live 23-check WebView2 E2E (from product/apps/desktop/)
cd apps/desktop
npm test
npm run build
cd src-tauri
cargo fmt --all -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features custom-protocol,e2e -- -D warnings
cargo test --offline --locked
cargo build --offline --locked --features custom-protocol,e2e
cd ..
node e2e/ask_e2e.mjs "<target-dir>/debug/safeevidence-desktop.exe"
```

---

## 6. Explicit External Boundaries Beyond V1 Research Workstation Scope (`plan-v1.7`)

1. **[Issue #3](https://github.com/TheHalfMoon/SafeEvidence/issues/3) (`EXT-04`):** Historical `P01-G01` pre-entry phase-ownership tracker remains truthfully `BLOCKED` unless assigned; V1 research workstation engineering in `product/` is complete under `EXT-02` + `plan-v1.7`.
2. **[Issue #4](https://github.com/TheHalfMoon/SafeEvidence/issues/4) (`EXT-03`, `ADR-0003`):** Actual clinical validation (`ACTUAL_CLINICAL_VALIDATION = FALSE`), regulated medical-device authorization (`ACTUAL_REGULATORY_AUTHORIZATION = FALSE`), patient-specific clinical decision support (`WP-21`), and real patient PHI remain strictly outside SafeEvidence V1 research scope.
3. **[Issue #5](https://github.com/TheHalfMoon/SafeEvidence/issues/5) (`EXT-01`, `EXT-05`, `EXT-07`, `ADR-0001`, `ADR-0004`):**
   - Private `DAL` (`T14`) is **permanently removed** and banned (`ADR-0001`).
   - Paid OS CA code-signing certificates (`EXT-05`, `OS_CA_CODE_SIGNED = FALSE`) and external neural weight distribution (`EXT-07`) remain optional outside zero-cost V1 research release qualification.
4. **[Issue #17](https://github.com/TheHalfMoon/SafeEvidence/issues/17) & [PR #43](https://github.com/TheHalfMoon/SafeEvidence/pull/43) (`EXT-06`, `ADR-0002`):** Internal mandatory human review is superseded by `AI_ASSISTED_SECURITY_QUALIFICATION` while truthfully recording `HUMAN_INDEPENDENT_SECURITY_REVIEW = FALSE`.

---

## 7. Wave 5 (`PR #102`) Merge and Post-Merge Evidence

- **Merge commit on `main`:** `0484bb608febfac09d67fa513675b07c4411034f` (`2026-12-07`).
- **Reviewed PR head:** `94ed14b799a00baed0fbbce0564c41fac9eefcd1`. Both AI review panels (Google EGM `egm-design`; security, governance and PStack `/ps-review` verifier) returned `PASS` with `0` blocking findings on this exact head. Alibaba `ocr v1.14.9` delegated review covered `18/18` reviewable files.
- **PR checks:** `15/15` passed on the reviewed head, including Windows and Ubuntu desktop end-to-end and the strict loopback port-80 privacy probe.
- **Post-merge `main` workflows on `0484bb60` (all `success`):**

| Workflow | Run ID |
|---|---|
| P00 Foundation Documentation | [47747209236](https://github.com/TheHalfMoon/SafeEvidence/actions/runs/47747209236) |
| P01 Pre-entry Documentary Guard | [47747209124](https://github.com/TheHalfMoon/SafeEvidence/actions/runs/47747209124) |
| G01a Synthetic Reproducibility | [47747209438](https://github.com/TheHalfMoon/SafeEvidence/actions/runs/47747209438) |
| Product Workspace | [47747209216](https://github.com/TheHalfMoon/SafeEvidence/actions/runs/47747209216) |
| Desktop Shell | [47747209262](https://github.com/TheHalfMoon/SafeEvidence/actions/runs/47747209262) |
| Desktop End-to-End | [47747209481](https://github.com/TheHalfMoon/SafeEvidence/actions/runs/47747209481) |
| Desktop End-to-End Linux | [47747209178](https://github.com/TheHalfMoon/SafeEvidence/actions/runs/47747209178) |

- **Local evidence (Windows 11):** frontend `20/20`, desktop Rust `51/51`, live WebView2 E2E `23/23`, governance `210/210`, `TA-02` SBOM `619` components, `SafeEvidenceBench` output SHA-256 `d783d07f357b43ce781cec018cc0e9f780df201a8dfc34e4298e84e0c126be11` (`12/12` splits).
- **Defects found by hosted CI and fixed before merge:** yanked `pin-project-lite 0.2.17` replaced by `0.2.19` in both lockfiles (`ADM-0010`/`ADM-0011` re-pinned); a `workstation_overview` IPC request left in flight at the E2E forced kill reached loopback port 80 (body `{}`, no user text) and is now settled before the kill. The probe was not weakened.
- **Carried forward and fixed in Wave 6:** the shared Ask/bilingual request counter could leave a superseded submit button disabled (fails safe; never displayed stale or uncommitted data). Wave 6 replaces it with independent per-request lanes.

### Unresolved external requirements (not engineering-actionable)

| Requirement | State | Owner action |
|---|---|---|
| `HUMAN_INDEPENDENT_SECURITY_REVIEW` | `FALSE` | Commission an independent human security review (`EXT-06`). |
| `OS_CA_CODE_SIGNED` | `FALSE` | Obtain OS CA code-signing certificates (paid; `EXT-05`). |
| `ACTUAL_CLINICAL_VALIDATION` | `FALSE` | Clinician-adjudicated validation under an Issue #4 clinical charter (`EXT-03`). |
| `ACTUAL_REGULATORY_AUTHORIZATION` | `FALSE` | Regulatory clearance by a competent authority (`EXT-09`). |
