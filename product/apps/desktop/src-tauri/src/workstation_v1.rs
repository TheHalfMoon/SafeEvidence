//! Wave 5 (`plan-v1.7`) bilingual research workstation backend projections & interactive commands:
//! 1. `DocumentsPaneView`: Native deterministic `FlateDecode` EN/AR PDF extraction (`TA-15`),
//!    hostile `/JavaScript` PDF quarantine, scanned-page abstention, and `SafeOCR` critical-field
//!    consensus vs degraded-scan verification (`T16`).
//! 2. `GuidelineSnapshotFhirView`: Guideline supersession & issuer-conflict evaluation (`WP-10`),
//!    committed `EvidenceSnapshot` full vs partial reproduction (`WP-12`), and FHIR R4 (`4.0.1`)
//!    non-clinical research fixture verification (`T09`, `ADR-0003`).
//! 3. `SystematicReviewSummaryView`: 2-pass conflict-safe deduplication, PRISMA 2020 state-machine
//!    replay (`T15`), and `MultinomialNbScreeningClassifier` active-learning screening (`T18`).
//! 4. `AnalysisPaneView`: `Paule-Mandel` + `HKSJ` random-effects meta-analysis with study-overlap
//!    refusal (`T19`, `TA-07`, `TA-18`) and live cached 12-split `SafeEvidenceBench` (`TA-23`).
//! 5. `PackBrokerSandboxChecks`: Ed25519 `PackStore` anti-rollback (`T07`), `NetworkLocked` +
//!    `TA-30` preview receipt broker verification (`T05`), and cross-OS worker sandbox (`T10`).
//! 6. `run_bilingual_research_ask`: Live English + vocalized Arabic hybrid retrieval (`BM25` +
//!    128-d dense + `RRF`) + `ask_bilingual` + `verify_bilingual_entailment` with raw scalar spans.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use safeevidence_ask::Direction;
use safeevidence_ask::bench_runner::{BenchPacket, run_safeevidence_bench};
use safeevidence_ask::bilingual_ask::{
    BilingualConcept, BilingualCorpus, BilingualDocument, TextLanguage, ask_bilingual,
};
use safeevidence_ask::hybrid_retrieval::hybrid_retrieve_bilingual;
use safeevidence_ask::nli_verifier::{NliLabel, verify_bilingual_entailment};
use safeevidence_contracts::FHIR_R4_VERSION;
use safeevidence_contracts::appraisal::CertaintyLevel;
use safeevidence_contracts::assurance::{ProofState, ReasonCode, TerminalOutcome};
use safeevidence_contracts::bilingual::contains_arabic_script;
use safeevidence_contracts::evidence::EvidenceCorpusRights;
use safeevidence_contracts::fhir::FhirUsageScope;
use safeevidence_contracts::guideline::{
    EvidenceSnapshot, GuidelineMetadata, GuidelineStatus, RecommendationStrength,
    SnapshotReproductionState, evaluate_guideline_set, verify_snapshot_reproduction,
};
use safeevidence_contracts::network::{
    BrokerDecision, BrokerReasonCode, EgressAllowlistEntry, EgressApprovalReceipt, EgressDataClass,
    EgressPurpose, NetworkBrokerRequest, NetworkMode,
};
use safeevidence_contracts::objects::{DigestSha256, OpaqueId};
use safeevidence_contracts::os_sandbox::OsSandboxPlan;
use safeevidence_contracts::packs::{
    PackArtifactEntry, PackArtifactKind, PackManifestV0, PackPromotionState,
};
use safeevidence_contracts::proof::{
    AnswerProofManifest, ApplicabilityState, ContradictionState, EvidenceSpan, ProofClaim,
    ProofComponents, SupportLabel,
};
use safeevidence_contracts::study::{
    AnalysisPopulation, ContributionKind, Known, ParticipantOverlapGroupId, PublicationState,
    ReportVersionKind, ResultId, ScopedId, StudyArmId, StudyId, SynthesisInput,
};
use safeevidence_docs::native_pdf::{
    PdfExtractError, extract_native_pdf_strict, zlib_compress_stored,
};
use safeevidence_docs::safeocr_contracts::{
    BoundingBox, CandidateSpan, Criticality, DecisionState, LabFieldCandidate, PageAsset,
};
use safeevidence_docs::safeocr_verify::{
    APPROVED_PERTURBATIONS, IndependentCropRead, PerturbationRead, SAFEOCR_POLICY_VERSION,
    verify_critical_field,
};
use safeevidence_fhir::{ADMITTED_UCUM_CODES, gate_fhir_json_scoped};
use safeevidence_meta::{
    RandomEffectsMethod, StudyEffectEntry, combine_independent_studies, effectsize_smd,
};
use safeevidence_network::{
    FixtureTransport, broker_invoke_governed, build_outbound_query_preview,
};
use safeevidence_pack::{
    PackStore, SYNTHETIC_PACK_TRUST_ROOT_ID, compute_content_digest, pack_signing_payload,
    sign_pack_payload,
};
use safeevidence_review::active_metrics::{ndcg as active_ndcg, wss_at_recall};
use safeevidence_review::classifiers::MultinomialNbScreeningClassifier;
use safeevidence_review::dedupe::dedupe_records;
use safeevidence_review::prisma_review::{
    ExclusionReason, ReviewDecision, ReviewEvent, prisma_summary, render_review_log_jsonl,
    replay_reviews_jsonl,
};
use safeevidence_review::queriers::{QueryStrategy, query_order};
use safeevidence_review::records::{EvidenceTier, Identifiers, LiteratureRecord};
use safeevidence_review::stoppers::{StopCriterion, should_stop};
use serde::Serialize;

use crate::ask_command::CitationView;

const MAX_BILINGUAL_QUERY_SCALARS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfPageView {
    pub page_number: u32,
    pub start_scalar: usize,
    pub end_scalar: usize,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeOcrCheckView {
    pub field_label: String,
    pub raw_value: String,
    pub unit_code: String,
    pub decision_state: String,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentsPaneView {
    pub pdf_document_id: String,
    pub pdf_digest_prefix: String,
    pub page_count: u32,
    pub pages: Vec<PdfPageView>,
    pub active_content_quarantined: bool,
    pub scanned_page_abstained: bool,
    pub safe_ocr_policy_version: String,
    pub safe_ocr_checks: Vec<SafeOcrCheckView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuidelineSnapshotFhirView {
    pub active_guideline_ids: Vec<String>,
    pub superseded_guideline_ids: Vec<String>,
    pub issuer_conflict_count: usize,
    pub contradiction_state: String,
    pub snapshot_id: String,
    pub snapshot_digest_prefix: String,
    pub snapshot_active_state: String,
    pub snapshot_revoked_state: String,
    pub fhir_version: String,
    pub fhir_resources_verified: usize,
    pub fhir_live_patient_blocked: bool,
    pub ucum_admitted_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystematicReviewSummaryView {
    pub identified_count: usize,
    pub deduplicated_count: usize,
    pub uncertain_pair_count: usize,
    pub screened_count: usize,
    pub included_count: usize,
    pub excluded_count: usize,
    pub review_log_digest_prefix: String,
    pub active_screening_wss: String,
    pub active_screening_ndcg: String,
    pub stopping_advisory_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchSplitRowView {
    pub split_id: String,
    pub acceptance_row: String,
    pub language_slice: String,
    pub item_count: usize,
    pub primary_metric_key: String,
    pub primary_metric_value: String,
    pub gate_passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisPaneView {
    pub estimator_label: String,
    pub independent_study_count: usize,
    pub pooled_effect_re: String,
    pub hksj_interval_lo: String,
    pub hksj_interval_hi: String,
    pub prediction_interval_lo: String,
    pub prediction_interval_hi: String,
    pub tau_squared: String,
    pub cochran_q: String,
    pub heterogeneity_ratio_i2: String,
    pub duplicate_study_refused: bool,
    pub bench_packet_digest_prefix: String,
    pub bench_split_count: usize,
    pub bench_all_gates_passed: bool,
    pub bench_splits: Vec<BenchSplitRowView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackBrokerSandboxChecks {
    pub signed_pack_store_verified: bool,
    pub anti_rollback_verified: bool,
    pub signed_pack_trust_root: String,
    pub broker_locked_denial_verified: bool,
    pub egress_preview_receipt_verified: bool,
    pub os_sandbox_target: String,
    pub os_sandbox_qualification: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BilingualAskView {
    pub schema_version: u8,
    pub fixture_only: bool,
    pub detected_language: String,
    pub outcome: TerminalOutcome,
    pub reason: ReasonCode,
    pub hybrid_rrf_hit_count: usize,
    pub nli_entailment_verified: bool,
    pub brief: Option<String>,
    pub proof_id: Option<String>,
    pub already_committed: bool,
    pub citations: Vec<CitationView>,
}

fn fmt4(v: f64) -> String {
    let rounded = (v * 10_000.0).round() / 10_000.0;
    let clean = if rounded == 0.0 { 0.0 } else { rounded };
    format!("{clean:.4}")
}

fn encode_utf16be_pdf_hex(text: &str) -> String {
    let mut hex = String::from("<FEFF");
    for unit in text.encode_utf16() {
        for b in unit.to_be_bytes() {
            hex.push_str(&format!("{b:02X}"));
        }
    }
    hex.push('>');
    hex
}

fn build_two_page_bilingual_pdf_bytes() -> Vec<u8> {
    let p1_content = b"BT /F1 12 Tf 72 720 Td (Page 1: Veltrixamine improved glimmer composite score by 6 points at 12 weeks.) Tj ET";
    let ar_line = "\u{0627}\u{0644}\u{0635}\u{0641}\u{062d}\u{0629} 2: \u{062d}\u{064e}\u{0633}\u{0651}\u{064e}\u{0646}\u{064e} \u{0641}\u{0644}\u{062a}\u{0631}\u{064a}\u{0643}\u{0633}\u{0627}\u{0645}\u{064a}\u{0646} \u{062f}\u{0631}\u{062c}\u{0627}\u{062a} \u{0627}\u{0644}\u{0648}\u{0645}\u{064a}\u{0636} \u{0628}\u{0645}\u{0642}\u{062f}\u{0627}\u{0631} 6 \u{0646}\u{0642}\u{0627}\u{0637}.";
    let p2_content = format!(
        "BT /F1 12 Tf 72 720 Td {} Tj ET",
        encode_utf16be_pdf_hex(ar_line)
    );

    let z1 = zlib_compress_stored(p1_content);
    let z2 = zlib_compress_stored(p2_content.as_bytes());

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.7\n");
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n");
    pdf.extend_from_slice(b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 5 0 R >>\nendobj\n");
    pdf.extend_from_slice(b"4 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 6 0 R >>\nendobj\n");
    pdf.extend_from_slice(
        format!(
            "5 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
            z1.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&z1);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    pdf.extend_from_slice(
        format!(
            "6 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
            z2.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&z2);
    pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
    pdf
}

pub fn build_documents_pane() -> Result<DocumentsPaneView, String> {
    let pdf_bytes = build_two_page_bilingual_pdf_bytes();
    let extracted = extract_native_pdf_strict("glimmer-bilingual-fixture.pdf", &pdf_bytes)
        .map_err(|e| format!("native PDF extraction failed: {e}"))?;

    let hostile_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n%%EOF\n";
    let active_content_quarantined = matches!(
        extract_native_pdf_strict("hostile.pdf", hostile_pdf),
        Err(PdfExtractError::Quarantined(_))
    );

    let scanned_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n4 0 obj\n<< /Length 0 >>\nstream\n\nendstream\nendobj\n%%EOF\n";
    let scanned_page_abstained = matches!(
        extract_native_pdf_strict("scanned.pdf", scanned_pdf),
        Err(PdfExtractError::ScannedPageRequiresOcr { page_number: 1 })
    );

    let doc_hex = extracted.document_sha256.to_hex();
    let page_asset = PageAsset::new(&doc_hex, 0, 1200, 1600, &doc_hex)
        .map_err(|e| format!("SafeOCR page asset error: {e}"))?;
    let bbox = BoundingBox::new(80, 120, 360, 170).map_err(|e| e.to_string())?;
    let span_ok = CandidateSpan::new(
        page_asset.clone(),
        bbox,
        "5.0",
        "ocr-primary-v1",
        "1.0",
        Some(0.96),
    )
    .map_err(|e| e.to_string())?;
    let candidate_ok = LabFieldCandidate::new(
        "Fasting glucose mean reduction",
        "5.0",
        Some("mmol/L".to_owned()),
        Criticality::Critical,
        vec![span_ok],
    )
    .map_err(|e| e.to_string())?;
    let ind_ok = IndependentCropRead {
        engine_name: "ocr-secondary-v1".to_owned(),
        text: Some("5.00".to_owned()),
        runtime_healthy: true,
    };
    let perts_ok: Vec<PerturbationRead> = APPROVED_PERTURBATIONS
        .iter()
        .map(|name| PerturbationRead {
            name: (*name).to_owned(),
            image_sha256: doc_hex.clone(),
            text: Some("5.0".to_owned()),
            runtime_healthy: true,
        })
        .collect();
    let rec_ok = verify_critical_field(candidate_ok, Some(&ind_ok), &perts_ok, true, true)
        .map_err(|e| e.to_string())?;

    let span_degraded =
        CandidateSpan::new(page_asset, bbox, "5.0", "ocr-primary-v1", "1.0", Some(0.45))
            .map_err(|e| e.to_string())?;
    let candidate_degraded = LabFieldCandidate::new(
        "Degraded decimal-damaged scan probe",
        "5.0",
        Some("mmol/L".to_owned()),
        Criticality::Critical,
        vec![span_degraded],
    )
    .map_err(|e| e.to_string())?;
    let ind_shift = IndependentCropRead {
        engine_name: "ocr-secondary-v1".to_owned(),
        text: Some("50".to_owned()),
        runtime_healthy: true,
    };
    let rec_shift =
        verify_critical_field(candidate_degraded, Some(&ind_shift), &perts_ok, true, true)
            .map_err(|e| e.to_string())?;

    let state_label = |s: DecisionState| match s {
        DecisionState::VerifiedAuto => "VERIFIED_AUTO".to_owned(),
        DecisionState::ReviewRequired => "REVIEW_REQUIRED".to_owned(),
        DecisionState::Abstained => "ABSTAINED".to_owned(),
    };

    if !active_content_quarantined || !scanned_page_abstained {
        return Err(
            "hostile PDF quarantine or scanned-page abstention invariant failed".to_owned(),
        );
    }

    Ok(DocumentsPaneView {
        pdf_document_id: "pdf-glimmer-bilingual-01".to_owned(),
        pdf_digest_prefix: doc_hex[..16].to_owned(),
        page_count: extracted.page_count,
        pages: extracted
            .pages
            .into_iter()
            .map(|p| PdfPageView {
                page_number: p.page_number,
                start_scalar: p.start_scalar,
                end_scalar: p.end_scalar,
                excerpt: p.text,
            })
            .collect(),
        active_content_quarantined,
        scanned_page_abstained,
        safe_ocr_policy_version: SAFEOCR_POLICY_VERSION.to_owned(),
        safe_ocr_checks: vec![
            SafeOcrCheckView {
                field_label: rec_ok.field.analyte_text,
                raw_value: rec_ok.field.value_text,
                unit_code: rec_ok.field.unit_text.unwrap_or_default(),
                decision_state: state_label(rec_ok.decision.state),
                rationale: "Canonical decimal 5.0 == 5.00 verified across 4 perturbations"
                    .to_owned(),
            },
            SafeOcrCheckView {
                field_label: rec_shift.field.analyte_text,
                raw_value: "5.0 vs 50".to_owned(),
                unit_code: rec_shift.field.unit_text.unwrap_or_default(),
                decision_state: state_label(rec_shift.decision.state),
                rationale: "Degraded decimal-point loss (5.0 -> 50) abstained fail-closed"
                    .to_owned(),
            },
        ],
    })
}

pub fn build_guideline_snapshot_fhir_summary() -> Result<GuidelineSnapshotFhirView, String> {
    let src_bytes =
        b"Synthetic adult guideline rationale: Veltrixamine 40 mg daily improved glimmer score.";
    let src_digest = DigestSha256::of(src_bytes);
    let span = EvidenceSpan {
        source_id: "doc-guideline-src-1".to_owned(),
        source_version: "1".to_owned(),
        source_digest: src_digest.clone(),
        start_scalar: 0,
        end_scalar: 85,
    };

    let g_old = GuidelineMetadata {
        guideline_id: "gdl-glimmer-2024-v1".to_owned(),
        issuer: "Synthetic Evidence Consortium".to_owned(),
        topic_concept: "glimmer_syndrome_adults".to_owned(),
        version: "1.0".to_owned(),
        issued_date: "2024-06-01".to_owned(),
        status: GuidelineStatus::Superseded,
        supersedes_guideline_id: None,
        recommendation: RecommendationStrength::NoRecommendation,
        rationale_summary: "Superseded 2024 draft awaiting adult trial follow-up.".to_owned(),
        certainty: CertaintyLevel::Low,
        source_digest: src_digest.clone(),
        cited_spans: vec![span.clone()],
    };
    let g_cur = GuidelineMetadata {
        guideline_id: "gdl-glimmer-2026-v2".to_owned(),
        issuer: "Synthetic Evidence Consortium".to_owned(),
        topic_concept: "glimmer_syndrome_adults".to_owned(),
        version: "2.0".to_owned(),
        issued_date: "2026-03-15".to_owned(),
        status: GuidelineStatus::Current,
        supersedes_guideline_id: Some("gdl-glimmer-2024-v1".to_owned()),
        recommendation: RecommendationStrength::ConditionalFor,
        rationale_summary: "Conditional research recommendation in adults based on Trial A."
            .to_owned(),
        certainty: CertaintyLevel::Moderate,
        source_digest: src_digest.clone(),
        cited_spans: vec![span.clone()],
    };
    let g_alt = GuidelineMetadata {
        guideline_id: "gdl-glimmer-panel-b-2026".to_owned(),
        issuer: "Independent Synthetic Panel B".to_owned(),
        topic_concept: "glimmer_syndrome_adults".to_owned(),
        version: "1.0".to_owned(),
        issued_date: "2026-04-01".to_owned(),
        status: GuidelineStatus::Current,
        supersedes_guideline_id: None,
        recommendation: RecommendationStrength::ConditionalAgainst,
        rationale_summary: "Panel B advises awaiting second independent adult cohort.".to_owned(),
        certainty: CertaintyLevel::Low,
        source_digest: src_digest,
        cited_spans: vec![span.clone()],
    };

    let eval = evaluate_guideline_set(&[g_old, g_cur, g_alt]).map_err(|e| format!("{e:?}"))?;
    let contradiction_label = match eval.contradiction_state {
        ContradictionState::None => "NONE".to_owned(),
        ContradictionState::NonMaterial => "NON_MATERIAL".to_owned(),
        ContradictionState::Material => "MATERIAL".to_owned(),
    };

    let q_text = "Does veltrixamine help adults with glimmer syndrome?";
    let brief_text = "Veltrixamine 40 mg daily improved glimmer score [doc-guideline-src-1].";
    let manifest = AnswerProofManifest {
        proof_id: "snap-proof-glimmer-01".to_owned(),
        question_snapshot_digest: DigestSha256::of(q_text.as_bytes()),
        final_text_digest: DigestSha256::of(brief_text.as_bytes()),
        state: ProofState::Committed,
        outcome: TerminalOutcome::AnswerWithCaution,
        reason: ReasonCode::None,
        post_verification_passed: true,
        verified_at_utc: "2026-11-27T00:00:00Z".to_owned(),
        validity_epoch: 1,
        rights_grant_version: "urn:safeevidence:rights:synthetic-owned-1".to_owned(),
        applicability: ApplicabilityState::ApplicableWithLimits,
        contradiction: ContradictionState::None,
        claims: vec![ProofClaim {
            claim_id: "claim-snap-1".to_owned(),
            material: true,
            support: SupportLabel::Supported,
            spans: vec![span],
            studies: Known::Known(vec![StudyId(ScopedId {
                scope: "vs1a".to_owned(),
                id: "study-veltrix-a".to_owned(),
                version: 1,
            })]),
            results: Known::Known(Vec::new()),
        }],
        components: ProofComponents {
            retriever: "safeevidence-hybrid-rrf-v1".to_owned(),
            reranker: None,
            translator: None,
            ocr: None,
            verifier: "safeevidence-nli-v1".to_owned(),
            generator: Some("extractive-span-v1".to_owned()),
            tools: Vec::new(),
            prompts: Vec::new(),
            policy: "p00-v1.7".to_owned(),
            thresholds: "default".to_owned(),
        },
    };

    let snapshot = EvidenceSnapshot::build(
        "snap-vs1a-glimmer-v1".to_owned(),
        q_text.to_owned(),
        1,
        manifest,
    )
    .map_err(|e| format!("{e:?}"))?;

    let mut active_store: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    active_store.insert(
        "doc-guideline-src-1".to_owned(),
        (src_bytes.as_slice(), false),
    );
    let rep_full =
        verify_snapshot_reproduction(&snapshot, &active_store).map_err(|e| format!("{e:?}"))?;

    let mut revoked_store: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    revoked_store.insert(
        "doc-guideline-src-1".to_owned(),
        (src_bytes.as_slice(), true),
    );
    let rep_revoked =
        verify_snapshot_reproduction(&snapshot, &revoked_store).map_err(|e| format!("{e:?}"))?;

    if !matches!(rep_full, SnapshotReproductionState::FullReproduction { .. })
        || !matches!(
            rep_revoked,
            SnapshotReproductionState::PartialReproduction { .. }
        )
    {
        return Err("snapshot active/revoked reproduction invariant failed".to_owned());
    }

    let state_str = |s: SnapshotReproductionState| match s {
        SnapshotReproductionState::FullReproduction { .. } => "FULL_REPRODUCTION".to_owned(),
        SnapshotReproductionState::PartialReproduction { .. } => "PARTIAL_REPRODUCTION".to_owned(),
    };

    // FHIR R4 (`4.0.1`) research interchange verification (`ADR-0003`):
    let fhir_payloads: [&[u8]; 3] = [
        br#"{"resourceType":"Patient","id":"syn-pat-01","gender":"female","birthDate":"1985-04-12"}"#,
        br#"{"resourceType":"Condition","id":"syn-cond-01","subject":{"reference":"Patient/syn-pat-01"},"code":{"coding":[{"system":"urn:safeevidence:synthetic","code":"GLIMMER-01"}]}}"#,
        br#"{"resourceType":"Observation","id":"syn-obs-01","status":"final","code":{"coding":[{"system":"http://loinc.org","code":"1558-6"}]},"valueQuantity":{"value":5,"unit":"mmol/L","system":"http://unitsofmeasure.org","code":"mmol/L"}}"#,
    ];
    let mut verified_fhir = 0_usize;
    for payload in fhir_payloads {
        gate_fhir_json_scoped(
            FhirUsageScope::SyntheticResearchFixture,
            "application/fhir+json",
            payload,
            Some(FHIR_R4_VERSION),
        )
        .map_err(|e| e.to_string())?;
        verified_fhir += 1;
    }
    let live_blocked = gate_fhir_json_scoped(
        FhirUsageScope::LiveClinicalPatientForbidden,
        "application/fhir+json",
        fhir_payloads[0],
        Some(FHIR_R4_VERSION),
    )
    .is_err();
    if !live_blocked {
        return Err("FHIR live clinical patient refusal gate failed".to_owned());
    }

    Ok(GuidelineSnapshotFhirView {
        active_guideline_ids: eval.active_guideline_ids,
        superseded_guideline_ids: eval.superseded_guideline_ids,
        issuer_conflict_count: eval.issuer_conflicts.len(),
        contradiction_state: contradiction_label,
        snapshot_id: snapshot.snapshot_id,
        snapshot_digest_prefix: snapshot.snapshot_digest.to_hex()[..16].to_owned(),
        snapshot_active_state: state_str(rep_full),
        snapshot_revoked_state: state_str(rep_revoked),
        fhir_version: FHIR_R4_VERSION.to_owned(),
        fhir_resources_verified: verified_fhir,
        fhir_live_patient_blocked: live_blocked,
        ucum_admitted_count: ADMITTED_UCUM_CODES.len(),
    })
}

pub fn build_systematic_review_summary() -> Result<SystematicReviewSummaryView, String> {
    let records = vec![
        LiteratureRecord {
            identifiers: Identifiers::new(Some("10.1000/vtx.2025.1"), None, None, None)
                .map_err(|e| e.to_string())?,
            title: "Randomized Synthetic Trial of Veltrixamine in Adult Glimmer Syndrome"
                .to_owned(),
            evidence_tier: EvidenceTier::Preprint,
            source_adapter: "synthetic".to_owned(),
            year: Some(2025),
            venue: None,
            authors: vec!["A. Researcher".to_owned()],
            abstract_text: Some("Preprint report.".to_owned()),
            license_spdx: Some("CC-BY-4.0".to_owned()),
            tags: Vec::new(),
        },
        LiteratureRecord {
            identifiers: Identifiers::new(
                Some("https://doi.org/10.1000/VTX.2025.1"),
                Some("99001122"),
                None,
                None,
            )
            .map_err(|e| e.to_string())?,
            title: "Randomized Synthetic Trial of Veltrixamine in Adult Glimmer Syndrome"
                .to_owned(),
            evidence_tier: EvidenceTier::PeerReviewed,
            source_adapter: "synthetic".to_owned(),
            year: Some(2025),
            venue: Some("J Synth Evidence".to_owned()),
            authors: vec!["A. Researcher".to_owned()],
            abstract_text: Some("Published report.".to_owned()),
            license_spdx: Some("CC-BY-4.0".to_owned()),
            tags: Vec::new(),
        },
        LiteratureRecord {
            identifiers: Identifiers::new(Some("10.1000/vtx.2025.2"), Some("99001123"), None, None)
                .map_err(|e| e.to_string())?,
            title: "Independent Placebo-Controlled Trial of Orbalin in Ember Fatigue".to_owned(),
            evidence_tier: EvidenceTier::PeerReviewed,
            source_adapter: "synthetic".to_owned(),
            year: Some(2025),
            venue: Some("J Synth Evidence".to_owned()),
            authors: vec!["B. Scientist".to_owned()],
            abstract_text: Some("Independent trial.".to_owned()),
            license_spdx: Some("CC-BY-4.0".to_owned()),
            tags: Vec::new(),
        },
        LiteratureRecord {
            identifiers: Identifiers::new(Some("10.1000/vtx.2020.9"), None, None, None)
                .map_err(|e| e.to_string())?,
            title: "Independent Placebo-Controlled Trial of Orbalin in Ember Fatigue".to_owned(),
            evidence_tier: EvidenceTier::PeerReviewed,
            source_adapter: "synthetic".to_owned(),
            year: Some(2020),
            venue: Some("Arch Synth".to_owned()),
            authors: vec!["C. Investigator".to_owned()],
            abstract_text: Some("5-year gap triggers human adjudication.".to_owned()),
            license_spdx: Some("CC-BY-4.0".to_owned()),
            tags: Vec::new(),
        },
    ];

    let deduped = dedupe_records(&records);
    let ids: Vec<String> = deduped
        .records
        .iter()
        .map(LiteratureRecord::record_id)
        .collect();
    if ids.len() != 3 || deduped.merges.len() != 1 || deduped.uncertain.len() != 1 {
        return Err(format!(
            "unexpected deduplication result: records={} merges={} uncertain={}",
            ids.len(),
            deduped.merges.len(),
            deduped.uncertain.len()
        ));
    }
    let events = vec![
        ReviewEvent::new(
            &ids[0],
            ReviewDecision::Pending,
            ReviewDecision::Include,
            "reviewer-synthetic-lead",
            "2026-11-27T00:00:00Z",
            "0.1.0",
            "803916d7",
            None,
            "Meets adult PICO criteria",
        )
        .map_err(|e| e.to_string())?,
        ReviewEvent::new(
            &ids[1],
            ReviewDecision::Pending,
            ReviewDecision::Include,
            "reviewer-synthetic-lead",
            "2026-11-27T00:01:00Z",
            "0.1.0",
            "803916d7",
            None,
            "Eligible independent study",
        )
        .map_err(|e| e.to_string())?,
        ReviewEvent::new(
            &ids[2],
            ReviewDecision::Pending,
            ReviewDecision::Exclude,
            "reviewer-synthetic-lead",
            "2026-11-27T00:02:00Z",
            "0.1.0",
            "803916d7",
            Some(ExclusionReason::WrongPopulation),
            "Historical cohort outside protocol window",
        )
        .map_err(|e| e.to_string())?,
    ];
    let (jsonl, log_digest) = render_review_log_jsonl(&events).map_err(|e| e.to_string())?;
    let replayed = replay_reviews_jsonl(&jsonl).map_err(|e| e.to_string())?;
    let summary = prisma_summary(&ids, &replayed, Some(records.len()));
    if summary.identified != Some(4)
        || summary.deduplicated != 3
        || summary.screened != 3
        || summary.included != 2
        || summary.excluded != 1
    {
        return Err("PRISMA flow conservation check failed".to_owned());
    }

    let seeds = vec![
        "Randomized trial of veltrixamine in adults with glimmer syndrome".to_owned(),
        "\u{062a}\u{062c}\u{0631}\u{0628}\u{0629} \u{0639}\u{0634}\u{0648}\u{0627}\u{0626}\u{064a}\u{0629} \u{0644}\u{062f}\u{0648}\u{0627}\u{0621} \u{0641}\u{0644}\u{062a}\u{0631}\u{064a}\u{0643}\u{0633}\u{0627}\u{0645}\u{064a}\u{0646} \u{0645}\u{0639} \u{0645}\u{062a}\u{0644}\u{0627}\u{0632}\u{0645}\u{0629} \u{0627}\u{0644}\u{0648}\u{0645}\u{064a}\u{0636}".to_owned(),
        "Photovoltaic perovskite solar cell annealing crystal lattice".to_owned(),
        "Alpine conifer soil nitrogen fixation under drought".to_owned(),
    ];
    let seed_labels = vec![true, true, false, false];
    let clf = MultinomialNbScreeningClassifier::fit(&seeds, &seed_labels, 1.0)
        .map_err(|e| e.to_string())?;
    let mut pool = Vec::new();
    let mut gold = Vec::new();
    for idx in 0..20_usize {
        if idx == 11 {
            pool.push(
                "Double-blind trial of veltrixamine in adults with glimmer syndrome".to_owned(),
            );
            gold.push(true);
        } else if idx == 16 {
            pool.push(
                "\u{062f}\u{0648}\u{0627}\u{0621} \u{0641}\u{0644}\u{062a}\u{0631}\u{064a}\u{0643}\u{0633}\u{0627}\u{0645}\u{064a}\u{0646} \u{0645}\u{0639} \u{0645}\u{062a}\u{0644}\u{0627}\u{0632}\u{0645}\u{0629} \u{0627}\u{0644}\u{0648}\u{0645}\u{064a}\u{0636}".to_owned(),
            );
            gold.push(true);
        } else {
            pool.push(format!(
                "Irrelevant materials study {idx} on solar cell annealing"
            ));
            gold.push(false);
        }
    }
    let scores = clf.predict_relevance_scores(&pool);
    let order = query_order(QueryStrategy::Max, &scores);
    let ordered_gold: Vec<bool> = order.iter().map(|&i| gold[i]).collect();
    let wss = wss_at_recall(&ordered_gold, 0.95).map_err(|e| e.to_string())?;
    let rank_ndcg = active_ndcg(&ordered_gold).map_err(|e| e.to_string())?;
    let cold_start_blocked = !should_stop(
        StopCriterion::NConsecutiveIrrelevant { n: 2 },
        &[false, false, false],
        pool.len(),
    );

    Ok(SystematicReviewSummaryView {
        identified_count: summary.identified.unwrap_or(records.len()),
        deduplicated_count: summary.deduplicated,
        uncertain_pair_count: deduped.uncertain.len(),
        screened_count: summary.screened,
        included_count: summary.included,
        excluded_count: summary.excluded,
        review_log_digest_prefix: log_digest.to_hex()[..16].to_owned(),
        active_screening_wss: fmt4(wss),
        active_screening_ndcg: fmt4(rank_ndcg),
        stopping_advisory_only: cold_start_blocked && order.len() == pool.len(),
    })
}

fn cached_bench_packet() -> Result<&'static BenchPacket, String> {
    static BENCH_CACHE: OnceLock<Result<BenchPacket, String>> = OnceLock::new();
    BENCH_CACHE
        .get_or_init(run_safeevidence_bench)
        .as_ref()
        .map_err(Clone::clone)
}

pub fn build_analysis_pane() -> Result<AnalysisPaneView, String> {
    let mean_t = [94.0, 98.0, 98.0, 94.0];
    let sd_t = [22.0, 21.0, 28.0, 19.0];
    let n_t = [60.0, 65.0, 40.0, 200.0];
    let mean_c = [92.0, 92.0, 88.0, 82.0];
    let sd_c = [20.0, 22.0, 26.0, 17.0];
    let n_c = [60.0, 65.0, 40.0, 200.0];
    let (eff, var) =
        effectsize_smd(&mean_t, &sd_t, &n_t, &mean_c, &sd_c, &n_c).map_err(|e| e.to_string())?;

    let make_entry = |idx: usize, study_id: &str| StudyEffectEntry {
        synthesis_input: SynthesisInput {
            result: ResultId(ScopedId {
                scope: "workstation-meta".to_owned(),
                id: format!("res-{idx}"),
                version: 1,
            }),
            study: StudyId(ScopedId {
                scope: "workstation-meta".to_owned(),
                id: study_id.to_owned(),
                version: 1,
            }),
            kind: ContributionKind::PrimaryStudy,
            title: format!("Synthetic Trial {study_id}"),
            report_kind: Known::Known(ReportVersionKind::Published),
            population: Known::Known(AnalysisPopulation::Itt),
            timepoint: Known::Known("12 weeks".to_owned()),
            arms: vec![StudyArmId(ScopedId {
                scope: "workstation-meta".to_owned(),
                id: format!("arm-{idx}"),
                version: 1,
            })],
            contains: Vec::new(),
            participants: Known::Known(ParticipantOverlapGroupId(ScopedId {
                scope: "workstation-meta".to_owned(),
                id: format!("cohort-{study_id}"),
                version: 1,
            })),
            denominator: Known::Known((n_t[idx] + n_c[idx]) as u64),
            covariance: Known::Unknown {
                reason: "independent primary trial".to_owned(),
            },
        },
        effect: eff[idx],
        variance: var[idx],
    };

    let entries = vec![
        make_entry(0, "st-glimmer-01"),
        make_entry(1, "st-glimmer-02"),
        make_entry(2, "st-glimmer-03"),
        make_entry(3, "st-glimmer-04"),
    ];
    let (_decision, pooled) =
        combine_independent_studies(&entries, &[], RandomEffectsMethod::PauleMandel, true, 0.05)
            .map_err(|e| e.to_string())?;

    let duplicate_refused = combine_independent_studies(
        &[
            make_entry(0, "st-glimmer-01"),
            make_entry(1, "st-glimmer-01"),
        ],
        &[],
        RandomEffectsMethod::DerSimonianLaird,
        false,
        0.05,
    )
    .is_err();

    if !duplicate_refused {
        return Err("duplicate-study pooling refusal gate failed".to_owned());
    }

    let pred = pooled
        .prediction_interval_re
        .ok_or_else(|| "missing prediction interval for k=4".to_owned())?;

    let packet = cached_bench_packet()?;
    if !packet.body.splits.iter().all(|s| s.gate_passed) {
        return Err("one or more SafeEvidenceBench splits failed gate check".to_owned());
    }
    let mut bench_splits = Vec::with_capacity(packet.body.splits.len());
    for split in &packet.body.splits {
        let chosen = split
            .metrics
            .iter()
            .find(|(k, _)| {
                let kl = k.to_ascii_lowercase();
                !kl.contains("percent") && !kl.contains("confidence") && !kl.contains('%')
            })
            .or_else(|| split.metrics.iter().next());
        let (raw_key, val) = match chosen {
            Some((k, m)) => (k.as_str(), m.point_estimate.clone()),
            None => ("gate_status", "1.0000".to_owned()),
        };
        let safe_key = raw_key
            .replace("percent", "ratio")
            .replace("confidence", "interval")
            .replace('%', "");
        bench_splits.push(BenchSplitRowView {
            split_id: split.split_id.clone(),
            acceptance_row: split.acceptance_row.clone(),
            language_slice: split.language_slice.clone(),
            item_count: split.item_count,
            primary_metric_key: safe_key,
            primary_metric_value: val,
            gate_passed: split.gate_passed,
        });
    }

    Ok(AnalysisPaneView {
        estimator_label: "Paule-Mandel + Student-t HKSJ".to_owned(),
        independent_study_count: entries.len(),
        pooled_effect_re: fmt4(pooled.mean_effect_re),
        hksj_interval_lo: fmt4(pooled.ci_re_hksj.lower),
        hksj_interval_hi: fmt4(pooled.ci_re_hksj.upper),
        prediction_interval_lo: fmt4(pred.lower),
        prediction_interval_hi: fmt4(pred.upper),
        tau_squared: fmt4(pooled.tau2),
        cochran_q: fmt4(pooled.q),
        heterogeneity_ratio_i2: fmt4(pooled.i2),
        duplicate_study_refused: duplicate_refused,
        bench_packet_digest_prefix: packet.packet_digest.to_hex()[..16].to_owned(),
        bench_split_count: packet.body.splits.len(),
        bench_all_gates_passed: packet.body.splits.iter().all(|s| s.gate_passed),
        bench_splits,
    })
}

pub fn verify_pack_broker_sandbox_posture() -> Result<PackBrokerSandboxChecks, String> {
    let art_entry = PackArtifactEntry {
        relative_path: "corpus/synthetic_vs1a.jsonl".to_owned(),
        kind: PackArtifactKind::CorpusJsonl,
        digest: DigestSha256::of(b"{\"doc_id\":\"doc-veltrix-a\"}\n"),
    };
    let artifacts = vec![art_entry];
    let content_digest = compute_content_digest(&artifacts);

    let make_signed_pack = |ver: &str, epoch: u64| -> PackManifestV0 {
        let payload = pack_signing_payload(
            "pack-vs1a-signed",
            ver,
            epoch,
            &content_digest.to_hex(),
            "urn:safeevidence:rights:synthetic-owned-1",
            "sbom:cyclonedx15:safeevidence-v1",
            "rust-1.98.1",
            &[],
        );
        let sig = sign_pack_payload(&payload);
        PackManifestV0 {
            pack_id: OpaqueId::new("pack-vs1a-signed"),
            version: ver.to_owned(),
            pack_epoch: epoch,
            content_digest: content_digest.clone(),
            artifacts: artifacts.clone(),
            rights_uri: "urn:safeevidence:rights:synthetic-owned-1".to_owned(),
            sbom_ref: "sbom:cyclonedx15:safeevidence-v1".to_owned(),
            runtime_requirements: "rust-1.98.1".to_owned(),
            benchmark_links: Vec::new(),
            promotion_state: PackPromotionState::Current,
            trust_root_id: SYNTHETIC_PACK_TRUST_ROOT_ID.to_owned(),
            signature_hex: sig,
        }
    };

    let mut pack_store = PackStore::new();
    let v1 = make_signed_pack("1.0.0", 1);
    let v2 = make_signed_pack("1.1.0", 2);
    let signed_ok = pack_store.admit(v1.clone()).is_ok() && pack_store.admit(v2).is_ok();
    let rollback_refused = pack_store.admit(v1).is_err();
    if !signed_ok || !rollback_refused {
        return Err("signed pack admission or anti-rollback invariant failed".to_owned());
    }

    let allowlist = vec![EgressAllowlistEntry {
        host: "packs.safeevidence.example".to_owned(),
        path_prefix: "/v1/packs".to_owned(),
        purposes: vec![EgressPurpose::EvidencePackUpdateCheck],
        data_classes: vec![EgressDataClass::NonPhiMetadata],
        enabled: true,
    }];
    let req = NetworkBrokerRequest {
        destination_host: "packs.safeevidence.example".to_owned(),
        destination_path: "/v1/packs/manifest.json".to_owned(),
        purpose: EgressPurpose::EvidencePackUpdateCheck,
        data_class: EgressDataClass::NonPhiMetadata,
        authorization_token_id: None,
        body_digest: None,
        fixture_id: Some("fx-manifest".to_owned()),
    };
    let fixture_transport = FixtureTransport;

    let locked_out = broker_invoke_governed(
        NetworkMode::NetworkLocked,
        &allowlist,
        &req,
        None,
        None,
        &fixture_transport,
    );
    let broker_locked_denial_verified = locked_out.decision == BrokerDecision::Deny
        && locked_out.reason == BrokerReasonCode::NetworkLocked
        && !locked_out.transport_sent;
    if !broker_locked_denial_verified {
        return Err("NetworkLocked broker denial invariant failed".to_owned());
    }

    let preview = build_outbound_query_preview(&req, "Check signed offline pack manifest epoch")
        .map_err(|e| format!("preview build failed: {e:?}"))?;
    let receipt = EgressApprovalReceipt {
        preview_digest: preview.preview_digest.clone(),
        user_confirmed_opt_in: true,
    };
    let governed_out = broker_invoke_governed(
        NetworkMode::EvidenceUpdateOnly,
        &allowlist,
        &req,
        Some(&preview),
        Some(&receipt),
        &fixture_transport,
    );
    let egress_preview_receipt_verified =
        governed_out.decision == BrokerDecision::Allow && governed_out.transport_sent;
    if !egress_preview_receipt_verified {
        return Err("TA-30 egress preview receipt invariant failed".to_owned());
    }

    let plan = if cfg!(windows) {
        OsSandboxPlan::windows_job_object_ready_base()
    } else if cfg!(target_os = "linux") {
        OsSandboxPlan::linux_landlock_ready_base(Vec::new())
    } else {
        OsSandboxPlan::macos_seatbelt_ready_base()
    };
    let target_json = serde_json::to_value(plan.target)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());
    let qual_json = serde_json::to_value(plan.qualification)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());

    Ok(PackBrokerSandboxChecks {
        signed_pack_store_verified: signed_ok,
        anti_rollback_verified: rollback_refused,
        signed_pack_trust_root: SYNTHETIC_PACK_TRUST_ROOT_ID.to_owned(),
        broker_locked_denial_verified,
        egress_preview_receipt_verified,
        os_sandbox_target: target_json,
        os_sandbox_qualification: qual_json,
    })
}

pub fn build_workstation_bilingual_corpus_with_authority(
    validity_epoch: u64,
    rights_grant_version: &str,
) -> BilingualCorpus {
    let lexicon = vec![
        BilingualConcept {
            concept_id: "cond_glimmer".to_owned(),
            en_terms: vec!["glimmer syndrome".to_owned()],
            ar_terms: vec![
                "\u{0645}\u{062a}\u{0644}\u{0627}\u{0632}\u{0645}\u{0629} \u{0627}\u{0644}\u{0648}\u{0645}\u{064a}\u{0636}"
                    .to_owned(),
            ],
        },
        BilingualConcept {
            concept_id: "cond_ember".to_owned(),
            en_terms: vec!["ember fatigue".to_owned()],
            ar_terms: vec![
                "\u{0625}\u{0631}\u{0647}\u{0627}\u{0642} \u{0627}\u{0644}\u{062c}\u{0645}\u{0631}"
                    .to_owned(),
            ],
        },
        BilingualConcept {
            concept_id: "int_veltrix".to_owned(),
            en_terms: vec!["veltrixamine".to_owned()],
            ar_terms: vec![
                "\u{0641}\u{0644}\u{062a}\u{0631}\u{064a}\u{0643}\u{0633}\u{0627}\u{0645}\u{064a}\u{0646}"
                    .to_owned(),
            ],
        },
        BilingualConcept {
            concept_id: "int_orbalin".to_owned(),
            en_terms: vec!["orbalin".to_owned()],
            ar_terms: vec![
                "\u{0623}\u{0648}\u{0631}\u{0628}\u{0627}\u{0644}\u{064a}\u{0646}".to_owned(),
            ],
        },
        BilingualConcept {
            concept_id: "pop_adults".to_owned(),
            en_terms: vec!["adults".to_owned()],
            ar_terms: vec!["\u{0627}\u{0644}\u{0628}\u{0627}\u{0644}\u{063a}\u{064a}\u{0646}".to_owned()],
        },
        BilingualConcept {
            concept_id: "pop_children".to_owned(),
            en_terms: vec!["children".to_owned()],
            ar_terms: vec!["\u{0627}\u{0644}\u{0623}\u{0637}\u{0641}\u{0627}\u{0644}".to_owned()],
        },
    ];

    let ar_text = "\u{062a}\u{062c}\u{0631}\u{0628}\u{0629} \u{0639}\u{0634}\u{0648}\u{0627}\u{0626}\u{064a}\u{0629} \u{0641}\u{064a} \u{0627}\u{0644}\u{0628}\u{0627}\u{0644}\u{063a}\u{064a}\u{0646}. \u{062d}\u{064e}\u{0633}\u{0651}\u{064e}\u{0646}\u{064e} \u{0641}\u{0644}\u{062a}\u{0631}\u{064a}\u{0643}\u{0633}\u{0627}\u{0645}\u{064a}\u{0646} \u{062f}\u{0631}\u{062c}\u{0627}\u{062a} \u{0645}\u{062a}\u{0644}\u{0627}\u{0632}\u{0645}\u{0629} \u{0627}\u{0644}\u{0648}\u{0645}\u{064a}\u{0636} \u{0628}\u{0645}\u{0642}\u{062f}\u{0627}\u{0631} \u{0666} \u{0646}\u{0642}\u{0627}\u{0637} \u{0639}\u{0646}\u{062f} \u{0661}\u{0662} \u{0623}\u{0633}\u{0628}\u{0648}\u{0639}\u{0627}\u{064b}.";
    let ar_finding = "\u{062d}\u{0633}\u{0646} \u{0641}\u{0644}\u{062a}\u{0631}\u{064a}\u{0643}\u{0633}\u{0627}\u{0645}\u{064a}\u{0646} \u{062f}\u{0631}\u{062c}\u{0627}\u{062a} \u{0645}\u{062a}\u{0644}\u{0627}\u{0632}\u{0645}\u{0629} \u{0627}\u{0644}\u{0648}\u{0645}\u{064a}\u{0636} \u{0628}\u{0645}\u{0642}\u{062f}\u{0627}\u{0631} 6 \u{0646}\u{0642}\u{0627}\u{0637} \u{0639}\u{0646}\u{062f} 12 \u{0627}\u{0633}\u{0628}\u{0648}\u{0639}\u{0627}.";

    let documents = vec![
        BilingualDocument {
            doc_id: "doc-bi-veltrix-en".to_owned(),
            study_id: "study-bi-veltrix-01".to_owned(),
            language: TextLanguage::En,
            title: "Synthetic Bilingual Trial A (English)".to_owned(),
            text: "Adult randomized trial. Veltrixamine improved glimmer syndrome scores by 6 points at 12 weeks."
                .to_owned(),
            finding: "Veltrixamine improved glimmer syndrome scores by 6 points at 12 weeks."
                .to_owned(),
            population_concept: "pop_adults".to_owned(),
            condition_concept: "cond_glimmer".to_owned(),
            intervention_concept: "int_veltrix".to_owned(),
            direction: Direction::Benefit,
            publication_state: PublicationState::Current,
            rights: EvidenceCorpusRights::SyntheticOwned,
        },
        BilingualDocument {
            doc_id: "doc-bi-veltrix-ar".to_owned(),
            study_id: "study-bi-veltrix-01".to_owned(),
            language: TextLanguage::Ar,
            title: "\u{062a}\u{062c}\u{0631}\u{0628}\u{0629} \u{0627}\u{0635}\u{0637}\u{0646}\u{0627}\u{0639}\u{064a}\u{0629} \u{062b}\u{0646}\u{0627}\u{0626}\u{064a}\u{0629} \u{0627}\u{0644}\u{0644}\u{063a}\u{0629}".to_owned(),
            text: ar_text.to_owned(),
            finding: ar_finding.to_owned(),
            population_concept: "pop_adults".to_owned(),
            condition_concept: "cond_glimmer".to_owned(),
            intervention_concept: "int_veltrix".to_owned(),
            direction: Direction::Benefit,
            publication_state: PublicationState::Current,
            rights: EvidenceCorpusRights::SyntheticOwned,
        },
    ];

    BilingualCorpus {
        description: "Invented bilingual synthetic research corpus (EN + vocalized AR).".to_owned(),
        validity_epoch,
        rights_grant_version: rights_grant_version.to_owned(),
        arabic_path_promoted: true,
        quality_appraised: false,
        lexicon,
        documents,
    }
}

#[must_use]
pub fn bilingual_refusal_view(
    detected_language: String,
    outcome: TerminalOutcome,
    reason: ReasonCode,
    hybrid_rrf_hit_count: usize,
) -> BilingualAskView {
    BilingualAskView {
        schema_version: 1,
        fixture_only: true,
        detected_language,
        outcome,
        reason,
        hybrid_rrf_hit_count,
        nli_entailment_verified: false,
        brief: None,
        proof_id: None,
        already_committed: false,
        citations: Vec::new(),
    }
}

pub fn evaluate_bilingual_candidate(
    query: &str,
    corpus: &BilingualCorpus,
) -> Result<(String, usize, safeevidence_ask::AskResult), BilingualAskView> {
    let detected_language = if contains_arabic_script(query) {
        "ar".to_owned()
    } else {
        "en".to_owned()
    };

    if query.trim().is_empty() || query.chars().count() > MAX_BILINGUAL_QUERY_SCALARS {
        return Err(bilingual_refusal_view(
            detected_language,
            TerminalOutcome::Abstain,
            ReasonCode::EvidenceInsufficient,
            0,
        ));
    }

    let rrf_hit_count = match hybrid_retrieve_bilingual(corpus, query, 10) {
        Ok(trace) => trace.rrf_fused_doc_ids.len(),
        Err(_) => {
            return Err(bilingual_refusal_view(
                detected_language,
                TerminalOutcome::Blocked,
                ReasonCode::PostVerificationFailed,
                0,
            ));
        }
    };
    let result = ask_bilingual(query, corpus);

    let (Some(manifest), Some(brief)) = (result.manifest.as_ref(), result.brief.as_ref()) else {
        return Err(bilingual_refusal_view(
            detected_language,
            result.outcome,
            result.reason,
            rrf_hit_count,
        ));
    };

    if brief.contains('%')
        || brief.to_ascii_lowercase().contains("confidence")
        || manifest.claims.is_empty()
    {
        return Err(bilingual_refusal_view(
            detected_language,
            TerminalOutcome::Abstain,
            ReasonCode::PostVerificationFailed,
            rrf_hit_count,
        ));
    }

    let mut span_count = 0_usize;
    let mut all_entailed = true;
    for claim in &manifest.claims {
        for span in &claim.spans {
            let Some(doc) = corpus.documents.iter().find(|d| d.doc_id == span.source_id) else {
                all_entailed = false;
                break;
            };
            let text_scalars = doc.text.chars().count();
            let start = span.start_scalar as usize;
            let end = span.end_scalar as usize;
            if start >= end || end > text_scalars {
                all_entailed = false;
                break;
            }
            let cited_slice: String = doc.text.chars().skip(start).take(end - start).collect();
            if cited_slice.trim().is_empty() || !brief.contains(&cited_slice) {
                all_entailed = false;
                break;
            }
            let nli = verify_bilingual_entailment(&cited_slice, &doc.text)
                .map(|v| v.label == NliLabel::Entails)
                .unwrap_or(false);
            if !nli {
                all_entailed = false;
                break;
            }
            span_count += 1;
        }
        if !all_entailed {
            break;
        }
    }

    if span_count == 0 || !all_entailed {
        return Err(bilingual_refusal_view(
            detected_language,
            TerminalOutcome::Abstain,
            ReasonCode::PostVerificationFailed,
            rrf_hit_count,
        ));
    }

    Ok((detected_language, rrf_hit_count, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt4_normalizes_negative_zero() {
        assert_eq!(fmt4(-0.00001), "0.0000");
        assert_eq!(fmt4(-0.0), "0.0000");
        assert_eq!(fmt4(0.412), "0.4120");
    }

    #[test]
    fn workstation_subsystem_builders_satisfy_invariants() {
        let docs = build_documents_pane().expect("documents pane");
        assert_eq!(docs.page_count, 2);
        assert!(docs.active_content_quarantined);
        assert!(docs.scanned_page_abstained);
        assert_eq!(docs.safe_ocr_checks[0].decision_state, "VERIFIED_AUTO");
        assert_eq!(docs.safe_ocr_checks[1].decision_state, "ABSTAINED");

        let gf = build_guideline_snapshot_fhir_summary().expect("guidelines & fhir");
        assert_eq!(gf.snapshot_active_state, "FULL_REPRODUCTION");
        assert_eq!(gf.snapshot_revoked_state, "PARTIAL_REPRODUCTION");
        assert!(gf.fhir_live_patient_blocked);

        let sr = build_systematic_review_summary().expect("systematic review");
        assert_eq!(sr.identified_count, 4);
        assert_eq!(sr.deduplicated_count, 3);
        assert_eq!(sr.uncertain_pair_count, 1);
        assert_eq!(sr.screened_count, 3);
        assert_eq!(sr.included_count, 2);
        assert_eq!(sr.excluded_count, 1);

        let analysis = build_analysis_pane().expect("analysis pane");
        assert!(analysis.duplicate_study_refused);
        assert_eq!(analysis.bench_split_count, 12);
        assert!(analysis.bench_all_gates_passed);

        let sec = verify_pack_broker_sandbox_posture().expect("pack broker sandbox");
        assert!(sec.signed_pack_store_verified);
        assert!(sec.anti_rollback_verified);
        assert!(sec.broker_locked_denial_verified);
        assert!(sec.egress_preview_receipt_verified);
    }

    #[test]
    fn evaluate_bilingual_candidate_verifies_scalar_spans_and_edge_cases() {
        let corpus = build_workstation_bilingual_corpus_with_authority(3, "synthetic-owned-1");

        let ar_q = "\u{0647}\u{0644} \u{064A}\u{0633}\u{0627}\u{0639}\u{062F} \u{0641}\u{0644}\u{062A}\u{0631}\u{064A}\u{0643}\u{0633}\u{0627}\u{0645}\u{064A}\u{0646} \u{0627}\u{0644}\u{0628}\u{0627}\u{0644}\u{063A}\u{064A}\u{0646} \u{0645}\u{0639} \u{0645}\u{062A}\u{0644}\u{0627}\u{0632}\u{0645}\u{0629} \u{0627}\u{0644}\u{0648}\u{0645}\u{064A}\u{0636}\u{061F}";
        let (lang, hits, res) = evaluate_bilingual_candidate(ar_q, &corpus).expect("ar candidate");
        assert_eq!(lang, "ar");
        assert!(hits >= 2);
        assert_eq!(res.outcome, TerminalOutcome::AnswerWithCaution);
        assert!(res.manifest.as_ref().is_some_and(|m| !m.claims.is_empty()));

        let (en_lang, _, en_res) = evaluate_bilingual_candidate(
            "Does veltrixamine help adults with glimmer syndrome?",
            &corpus,
        )
        .expect("en candidate");
        assert_eq!(en_lang, "en");
        assert_eq!(en_res.outcome, TerminalOutcome::AnswerWithCaution);

        let empty = evaluate_bilingual_candidate("   ", &corpus).expect_err("empty abstains");
        assert_eq!(empty.outcome, TerminalOutcome::Abstain);
        assert_eq!(empty.reason, ReasonCode::EvidenceInsufficient);

        let over =
            evaluate_bilingual_candidate(&"x".repeat(MAX_BILINGUAL_QUERY_SCALARS + 1), &corpus)
                .expect_err("oversize abstains");
        assert_eq!(over.outcome, TerminalOutcome::Abstain);
        assert_eq!(over.reason, ReasonCode::EvidenceInsufficient);
    }
}
