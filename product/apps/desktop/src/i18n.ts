// Bilingual English and Arabic UI catalogue and RTL/LTR keyboard navigation helpers (WP-19 / TA-22).
// Arabic literals are encoded as ASCII Unicode escapes to preserve repository source hygiene.

import { FUNNEL_STAGES, OUTCOMES, REASONS, type Funnel, type Outcome, type Reason } from "./ask-view.ts";
import { CERTAINTY_LEVELS, type CertaintyKey } from "./workstation-types.ts";

export type Locale = "en" | "ar";
export type WorkstationTab =
  | "ask"
  | "documents"
  | "evidence"
  | "review"
  | "analysis"
  | "privacy";

export const WORKSTATION_TABS: readonly WorkstationTab[] = [
  "ask",
  "documents",
  "evidence",
  "review",
  "analysis",
  "privacy",
];

export function directionForLocale(locale: Locale): "ltr" | "rtl" {
  return locale === "ar" ? "rtl" : "ltr";
}

/**
 * WAI-ARIA tablist keyboard movement: in LTR `ArrowRight` advances and `ArrowLeft` moves back;
 * in RTL `ArrowLeft` advances and `ArrowRight` moves back.
 */
export function nextTabForKey(
  current: WorkstationTab,
  key: string,
  dir: "ltr" | "rtl",
): WorkstationTab | null {
  const index = WORKSTATION_TABS.indexOf(current);
  if (index < 0) return null;
  if (key === "Home") return WORKSTATION_TABS[0] ?? null;
  if (key === "End") return WORKSTATION_TABS[WORKSTATION_TABS.length - 1] ?? null;
  const forwardKey = dir === "rtl" ? "ArrowLeft" : "ArrowRight";
  const backwardKey = dir === "rtl" ? "ArrowRight" : "ArrowLeft";
  if (key === forwardKey) {
    return WORKSTATION_TABS[(index + 1) % WORKSTATION_TABS.length] ?? null;
  }
  if (key === backwardKey) {
    return WORKSTATION_TABS[(index - 1 + WORKSTATION_TABS.length) % WORKSTATION_TABS.length] ?? null;
  }
  return null;
}

export type UiCatalogue = {
  skipToMain: string;
  askHeading: string;
  workstationHeading: string;
  sectionsNavLabel: string;
  switchLocaleButton: string;
  fixtureNotice: string;
  tabs: Record<WorkstationTab, string>;
  questionLabel: string;
  checkingButton: string;
  askButton: string;
  bilingualSectionHeading: string;
  bilingualQueryLabel: string;
  bilingualAskButton: string;
  bilingualDetectedLangLabel: string;
  bilingualHybridHitsLabel: string;
  bilingualNliVerifiedLabel: string;
  failurePrefix: string;
  askedLabel: string;
  alreadyCommitted: string;
  justCommitted: string;
  citationsHeading: string;
  showCitedSpanPrefix: string;
  sourceHeadingPrefix: string;
  versionPrefix: string;
  traceHeading: string;
  excludedHeading: string;
  loadingOverview: string;
  documentsHeading: string;
  pdfReaderHeading: string;
  pdfDocIdLabel: string;
  pdfPagesLabel: string;
  pdfActiveContentBlockedLabel: string;
  pdfScannedAbstainLabel: string;
  colPageNum: string;
  colExcerpt: string;
  safeOcrHeading: string;
  safeOcrPolicyLabel: string;
  colField: string;
  colRawValue: string;
  colUnit: string;
  colDecision: string;
  colRationale: string;
  evidenceHeading: string;
  totalDocsLabel: string;
  independentStudiesLabel: string;
  colDocId: string;
  colStudyId: string;
  colPopulation: string;
  colStanding: string;
  colRights: string;
  colDigest: string;
  guidelinesHeading: string;
  activeGuidelinesLabel: string;
  supersededGuidelinesLabel: string;
  issuerConflictsLabel: string;
  snapshotReproductionLabel: string;
  fhirResearchGateLabel: string;
  ucumSubsetLabel: string;
  reviewHeading: string;
  protocolHeading: string;
  protocolVersionLabel: string;
  auditEventsLabel: string;
  spanAuditLabel: string;
  offsetProjectionLabel: string;
  prismaFlowHeading: string;
  prismaIdentifiedLabel: string;
  prismaDeduplicatedLabel: string;
  prismaScreenedLabel: string;
  prismaUncertainPairsLabel: string;
  activeScreeningWssLabel: string;
  activeScreeningNdcgLabel: string;
  extractionsHeading: string;
  colOutcome: string;
  colEstimate: string;
  colSpan: string;
  colState: string;
  colQuote: string;
  colAction: string;
  confirmExtractionButton: string;
  confirmedBadge: string;
  appraisalHeading: string;
  certaintyLabel: string;
  confirmGradeButton: string;
  analysisHeading: string;
  metaPoolingHeading: string;
  estimatorLabel: string;
  pooledEffectLabel: string;
  hksjIntervalLabel: string;
  predictionIntervalLabel: string;
  heterogeneityI2Label: string;
  cochranQLabel: string;
  duplicateStudyRefusedLabel: string;
  benchHeading: string;
  benchDigestLabel: string;
  benchSplitsPassedLabel: string;
  colSplitId: string;
  colAcceptance: string;
  colLangSlice: string;
  colMetricKey: string;
  colMetricValue: string;
  packsHeading: string;
  validityEpochLabel: string;
  rightsGrantLabel: string;
  packIdLabel: string;
  signedPackVerifiedLabel: string;
  antiRollbackVerifiedLabel: string;
  admissibleDocsHeading: string;
  excludedPackHeading: string;
  privacyHeading: string;
  networkPostureLabel: string;
  httpClientsLabel: string;
  brokerLockedDenialLabel: string;
  egressPreviewReceiptLabel: string;
  osSandboxLabel: string;
  vaultDomainLabel: string;
  schemaDigestLabel: string;
  storeEstablishedLabel: string;
  recordDoctorLabel: string;
  mimeQuarantineLabel: string;
  recoveryEnvelopeLabel: string;
  privateDataReadyLabel: string;
  residualRiskHeading: string;
  incognitoDefaultLabel: string;
  outboundOptInLabel: string;
  clinicalAuthorizedLabel: string;
  qualificationAxesHeading: string;
  completedEngineeringAxisLabel: string;
  independentlyVerifiedAxisLabel: string;
  aiSecurityAxisLabel: string;
  automatedEvalAxisLabel: string;
  researchReleaseAxisLabel: string;
  clinicalValidationAxisLabel: string;
  regulatoryAxisLabel: string;
  humanSecurityAxisLabel: string;
  osCodeSignedAxisLabel: string;
  yesValue: string;
  noValue: string;
  outcomes: Record<Outcome, string>;
  reasons: Record<Reason, string>;
  funnelLabels: Record<keyof Funnel, string>;
  certaintyLevels: Record<CertaintyKey, string>;
};

const EN_FUNNEL = Object.fromEntries(FUNNEL_STAGES) as Record<keyof Funnel, string>;

export const UI_TEXT: Record<Locale, UiCatalogue> = {
  en: {
    skipToMain: "Skip to main content",
    askHeading: "SafeEvidence Ask",
    workstationHeading: "SafeEvidence Workstation",
    sectionsNavLabel: "Workstation views",
    switchLocaleButton: "\u0627\u0644\u0639\u0631\u0628\u064A\u0629 (RTL)",
    fixtureNotice: "Invented engineering fixture. Not medical information.",
    tabs: {
      ask: "Ask",
      documents: "Documents & OCR",
      evidence: "Evidence & Sources",
      review: "Deep Review",
      analysis: "Meta-Analysis & Bench",
      privacy: "Privacy & Packs",
    },
    questionLabel: "Question",
    checkingButton: "Checking",
    askButton: "Ask",
    bilingualSectionHeading: "Bilingual Hybrid Research Query (English & Vocalized Arabic)",
    bilingualQueryLabel: "Bilingual research query",
    bilingualAskButton: "Run Hybrid Query",
    bilingualDetectedLangLabel: "Detected query language",
    bilingualHybridHitsLabel: "Hybrid RRF retrieved documents",
    bilingualNliVerifiedLabel: "Bilingual NLI entailment verified",
    failurePrefix: "No answer is shown: ",
    askedLabel: "Asked: ",
    alreadyCommitted: "Already committed as proof",
    justCommitted: "Just committed as proof",
    citationsHeading: "Citations",
    showCitedSpanPrefix: "Show the cited span in ",
    sourceHeadingPrefix: "Source ",
    versionPrefix: ", version ",
    traceHeading: "What was considered",
    excludedHeading: "Excluded",
    loadingOverview: "Loading verified workstation state...",
    documentsHeading: "Document Intelligence: Native PDF Reader & SafeOCR Verifier",
    pdfReaderHeading: "Deterministic Native FlateDecode PDF Extraction",
    pdfDocIdLabel: "Document artifact",
    pdfPagesLabel: "Extracted pages",
    pdfActiveContentBlockedLabel: "Active-content PDF quarantine verified",
    pdfScannedAbstainLabel: "Scanned-page fail-closed abstention verified",
    colPageNum: "Page",
    colExcerpt: "Extracted page text",
    safeOcrHeading: "SafeOCR Critical Numeric, Unit & Negation Verification",
    safeOcrPolicyLabel: "SafeOCR policy",
    colField: "Critical field",
    colRawValue: "Observed value",
    colUnit: "UCUM unit",
    colDecision: "Decision",
    colRationale: "Verification rationale",
    evidenceHeading: "Canonical Evidence, Guidelines, Snapshots & FHIR R4 Registry",
    totalDocsLabel: "Corpus reports",
    independentStudiesLabel: "Active independent primary studies",
    colDocId: "Report ID",
    colStudyId: "Study ID",
    colPopulation: "Population",
    colStanding: "Standing",
    colRights: "Rights",
    colDigest: "SHA-256 prefix",
    guidelinesHeading: "Guideline Supersession, Evidence Snapshots & FHIR R4 Research Gate",
    activeGuidelinesLabel: "Active guidelines",
    supersededGuidelinesLabel: "Superseded guidelines",
    issuerConflictsLabel: "Active issuer conflicts",
    snapshotReproductionLabel: "Snapshot reproduction (active / revoked)",
    fhirResearchGateLabel: "FHIR R4 research resources verified (live patient blocked)",
    ucumSubsetLabel: "Admitted UCUM unit codes",
    reviewHeading: "Systematic Review Workspace: Deduplication, PRISMA 2020 & GRADE",
    protocolHeading: "Locked Review Protocol",
    protocolVersionLabel: "Protocol version",
    auditEventsLabel: "Hash-chained audit events",
    spanAuditLabel: "Opaque span-overlap audit",
    offsetProjectionLabel: "Verified scalar-offset adapter formats",
    prismaFlowHeading: "PRISMA 2020 Deduplication & Active-Learning Screening",
    prismaIdentifiedLabel: "Identified records",
    prismaDeduplicatedLabel: "Conflict-safe deduplicated",
    prismaScreenedLabel: "Screened (included / excluded)",
    prismaUncertainPairsLabel: "Uncertain pairs routed to human review",
    activeScreeningWssLabel: "Active screening WSS at 0.95 recall",
    activeScreeningNdcgLabel: "Active screening ranking nDCG",
    extractionsHeading: "Quote-Anchored Structured Extractions",
    colOutcome: "Outcome",
    colEstimate: "Anchored estimate",
    colSpan: "Scalar span",
    colState: "Governance state",
    colQuote: "Verbatim source quote",
    colAction: "Researcher action",
    confirmExtractionButton: "Confirm Span",
    confirmedBadge: "Confirmed",
    appraisalHeading: "GRADE Summary of Findings",
    certaintyLabel: "GRADE certainty",
    confirmGradeButton: "Confirm GRADE Assessment",
    analysisHeading: "Quantitative Meta-Analysis & 12-Split SafeEvidenceBench",
    metaPoolingHeading: "Random-Effects Study Pooling & Independence Gate",
    estimatorLabel: "Estimator",
    pooledEffectLabel: "Pooled random-effects SMD",
    hksjIntervalLabel: "Student-t HKSJ interval",
    predictionIntervalLabel: "Prediction interval",
    heterogeneityI2Label: "Heterogeneity ratio I2 (unitless)",
    cochranQLabel: "Cochran Q statistic",
    duplicateStudyRefusedLabel: "Duplicate-study pooling refused",
    benchHeading: "SafeEvidenceBench Deterministic 12-Split Suite",
    benchDigestLabel: "Packet SHA-256 prefix",
    benchSplitsPassedLabel: "All registered benchmark gates passed",
    colSplitId: "Split ID",
    colAcceptance: "Gate",
    colLangSlice: "Languages",
    colMetricKey: "Primary metric",
    colMetricValue: "Measured value",
    packsHeading: "Signed Offline Evidence Packs & Anti-Rollback",
    validityEpochLabel: "Active validity epoch",
    rightsGrantLabel: "Rights grant version",
    packIdLabel: "Admissible pack manifest",
    signedPackVerifiedLabel: "Ed25519 pack signature verified",
    antiRollbackVerifiedLabel: "Monotonic epoch anti-rollback verified",
    admissibleDocsHeading: "Admitted into offline pack",
    excludedPackHeading: "Excluded from pack build",
    privacyHeading: "Local-First Privacy, Network Broker, OS Sandbox & Qualification Posture",
    networkPostureLabel: "Runtime network mode",
    httpClientsLabel: "Core HTTP client libraries present",
    brokerLockedDenialLabel: "NetworkLocked broker denial verified",
    egressPreviewReceiptLabel: "TA-30 outbound preview receipt verified",
    osSandboxLabel: "Host OS worker confinement backend",
    vaultDomainLabel: "Vault cryptographic domain",
    schemaDigestLabel: "Proof-store schema digest",
    storeEstablishedLabel: "Encrypted local vault established",
    recordDoctorLabel: "Append-only record-semantics doctor verified",
    mimeQuarantineLabel: "Hostile-MIME magic-byte quarantine active",
    recoveryEnvelopeLabel: "Argon2id recovery envelope enrolled",
    privateDataReadyLabel: "Private-data readiness authorized",
    residualRiskHeading: "Open OS-level residual-risk classes",
    incognitoDefaultLabel: "Ephemeral WebView profile default",
    outboundOptInLabel: "Saved-query outbound surveillance opt-in",
    clinicalAuthorizedLabel: "Clinical patient-care use authorized",
    qualificationAxesHeading: "Truth-in-Qualification Declaration (V1.7)",
    completedEngineeringAxisLabel: "Engineering implementation complete",
    independentlyVerifiedAxisLabel: "Independently verified by multi-agent panel and cross-OS CI",
    aiSecurityAxisLabel: "AI-assisted security qualification active",
    automatedEvalAxisLabel: "Automated scientific evaluation active",
    researchReleaseAxisLabel: "Research release qualification active (offline bundle)",
    clinicalValidationAxisLabel: "Clinician-adjudicated clinical validation completed",
    regulatoryAxisLabel: "Regulatory medical-device authorization granted",
    humanSecurityAxisLabel: "Human independent security review completed",
    osCodeSignedAxisLabel: "External OS CA code-signing completed",
    yesValue: "Yes",
    noValue: "No",
    outcomes: OUTCOMES,
    reasons: REASONS,
    funnelLabels: EN_FUNNEL,
    certaintyLevels: CERTAINTY_LEVELS,
  },
  ar: {
    skipToMain: "\u0627\u0644\u0627\u0646\u062A\u0642\u0627\u0644 \u0625\u0644\u0649 \u0627\u0644\u0645\u062D\u062A\u0648\u0649 \u0627\u0644\u0631\u0626\u064A\u0633\u064A",
    askHeading: "SafeEvidence \u2014 \u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645",
    workstationHeading: "SafeEvidence \u2014 \u0645\u062D\u0637\u0629 \u0627\u0644\u0623\u062F\u0644\u0629",
    sectionsNavLabel: "\u0623\u0642\u0633\u0627\u0645 \u0645\u062D\u0637\u0629 \u0627\u0644\u0639\u0645\u0644",
    switchLocaleButton: "English (LTR)",
    fixtureNotice: "\u0628\u064A\u0627\u0646\u0627\u062A \u0627\u062E\u062A\u0628\u0627\u0631 \u0647\u0646\u062F\u0633\u064A\u0629 \u0645\u062E\u062A\u0644\u0642\u0629. \u0644\u064A\u0633\u062A \u0645\u0639\u0644\u0648\u0645\u0627\u062A \u0637\u0628\u064A\u0629.",
    tabs: {
      ask: "\u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645",
      documents: "\u0627\u0644\u0648\u062B\u0627\u0626\u0642 \u0648\u0627\u0644\u062A\u0639\u0631\u0641 \u0627\u0644\u0636\u0648\u0626\u064A",
      evidence: "\u0627\u0644\u0623\u062F\u0644\u0629 \u0648\u0627\u0644\u0645\u0635\u0627\u062F\u0631",
      review: "\u0627\u0644\u0645\u0631\u0627\u062C\u0639\u0629 \u0627\u0644\u0645\u0639\u0645\u0642\u0629",
      analysis: "\u0627\u0644\u062A\u062D\u0644\u064A\u0644 \u0627\u0644\u062A\u0644\u0648\u064A \u0648\u0627\u0644\u0645\u0639\u064A\u0627\u0631",
      privacy: "\u0627\u0644\u062E\u0635\u0648\u0635\u064A\u0629 \u0648\u0627\u0644\u062D\u0632\u0645",
    },
    questionLabel: "\u0627\u0644\u0633\u0624\u0627\u0644",
    checkingButton: "\u062C\u0627\u0631\u064D \u0627\u0644\u062A\u062D\u0642\u0642",
    askButton: "\u0627\u0633\u0623\u0644",
    bilingualSectionHeading: "\u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645 \u0627\u0644\u0628\u062D\u062B\u064A \u0627\u0644\u0647\u062C\u064A\u0646 \u062B\u0646\u0627\u0626\u064A \u0627\u0644\u0644\u063A\u0629 (\u0627\u0644\u0639\u0631\u0628\u064A\u0629 \u0627\u0644\u0645\u0634\u0643\u0644\u0629 \u0648\u0627\u0644\u0625\u0646\u062C\u0644\u064A\u0632\u064A\u0629)",
    bilingualQueryLabel: "\u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645 \u0627\u0644\u0628\u062D\u062B\u064A \u062B\u0646\u0627\u0626\u064A \u0627\u0644\u0644\u063A\u0629",
    bilingualAskButton: "\u062A\u0634\u063A\u064A\u0644 \u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645 \u0627\u0644\u0647\u062C\u064A\u0646",
    bilingualDetectedLangLabel: "\u0644\u063A\u0629 \u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645 \u0627\u0644\u0645\u0643\u062A\u0634\u0641\u0629",
    bilingualHybridHitsLabel: "\u0646\u062A\u0627\u0626\u062C \u0627\u0644\u062F\u0645\u062C \u0627\u0644\u0647\u062C\u064A\u0646 RRF",
    bilingualNliVerifiedLabel: "\u062A\u062D\u0642\u0642 \u0627\u0644\u0627\u0633\u062A\u0644\u0632\u0627\u0645 \u0627\u0644\u0644\u063A\u0648\u064A NLI",
    failurePrefix: "\u0644\u0645 \u064A\u062A\u0645 \u0639\u0631\u0636 \u0625\u062C\u0627\u0628\u0629: ",
    askedLabel: "\u0627\u0644\u0633\u0624\u0627\u0644 \u0627\u0644\u0645\u0637\u0631\u0648\u062D: ",
    alreadyCommitted: "\u0645\u062B\u0628\u062A \u0645\u0633\u0628\u0642\u0627\u064B \u0643\u0625\u062B\u0628\u0627\u062A",
    justCommitted: "\u062A\u0645 \u062A\u062B\u0628\u064A\u062A\u0647 \u0627\u0644\u0622\u0646 \u0643\u0625\u062B\u0628\u0627\u062A",
    citationsHeading: "\u0627\u0644\u0627\u0633\u062A\u0634\u0647\u0627\u062F\u0627\u062A",
    showCitedSpanPrefix: "\u0625\u0638\u0647\u0627\u0631 \u0627\u0644\u0645\u0642\u0637\u0639 \u0627\u0644\u0645\u0642\u062A\u0628\u0633 \u0641\u064A ",
    sourceHeadingPrefix: "\u0627\u0644\u0645\u0635\u062F\u0631 ",
    versionPrefix: "\u060C \u0627\u0644\u0625\u0635\u062F\u0627\u0631 ",
    traceHeading: "\u0645\u0627 \u062A\u0645 \u0641\u062D\u0635\u0647",
    excludedHeading: "\u0627\u0644\u0645\u0633\u062A\u0628\u0639\u062F\u0627\u062A",
    loadingOverview: "\u062C\u0627\u0631\u064D \u062A\u062D\u0645\u064A\u0644 \u062D\u0627\u0644\u0629 \u0645\u062D\u0637\u0629 \u0627\u0644\u0639\u0645\u0644 \u0627\u0644\u0645\u0648\u062B\u0642\u0629...",
    documentsHeading: "\u0630\u0643\u0627\u0621 \u0627\u0644\u0648\u062B\u0627\u0626\u0642: \u0642\u0627\u0631\u0626 PDF \u0627\u0644\u0623\u0635\u0644\u064A \u0648\u0645\u062F\u0642\u0642 SafeOCR",
    pdfReaderHeading: "\u0627\u0644\u0627\u0633\u062A\u062E\u0631\u0627\u062C \u0627\u0644\u062D\u062A\u0645\u064A \u0644\u0645\u0644\u0641\u0627\u062A PDF \u0627\u0644\u0645\u0636\u063A\u0648\u0637\u0629 FlateDecode",
    pdfDocIdLabel: "\u0645\u0639\u0631\u0641 \u0627\u0644\u0648\u062B\u064A\u0642\u0629",
    pdfPagesLabel: "\u0627\u0644\u0635\u0641\u062D\u0627\u062A \u0627\u0644\u0645\u0633\u062A\u062E\u0631\u062C\u0629",
    pdfActiveContentBlockedLabel: "\u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u0639\u0632\u0644 \u0627\u0644\u0645\u062D\u062A\u0648\u0649 \u0627\u0644\u0646\u0634\u0637 \u0641\u064A PDF",
    pdfScannedAbstainLabel: "\u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u0627\u0644\u0627\u0645\u062A\u0646\u0627\u0639 \u0627\u0644\u0622\u0645\u0646 \u0644\u0644\u0635\u0641\u062D\u0627\u062A \u0627\u0644\u0645\u0645\u0633\u0648\u062D\u0629",
    colPageNum: "\u0627\u0644\u0635\u0641\u062D\u0629",
    colExcerpt: "\u0646\u0635 \u0627\u0644\u0635\u0641\u062D\u0629 \u0627\u0644\u0645\u0633\u062A\u062E\u0631\u062C",
    safeOcrHeading: "\u062A\u062D\u0642\u0642 SafeOCR \u0645\u0646 \u0627\u0644\u0623\u0631\u0642\u0627\u0645 \u0648\u0627\u0644\u0648\u062D\u062F\u0627\u062A \u0648\u0627\u0644\u0646\u0641\u064A \u0627\u0644\u062D\u0631\u062C",
    safeOcrPolicyLabel: "\u0633\u064A\u0627\u0633\u0629 SafeOCR",
    colField: "\u0627\u0644\u062D\u0642\u0644 \u0627\u0644\u062D\u0631\u062C",
    colRawValue: "\u0627\u0644\u0642\u064A\u0645\u0629 \u0627\u0644\u0645\u0631\u0635\u0648\u062F\u0629",
    colUnit: "\u0648\u062D\u062F\u0629 UCUM",
    colDecision: "\u0627\u0644\u0642\u0631\u0627\u0631",
    colRationale: "\u0645\u0633\u0648\u063A \u0627\u0644\u062A\u062D\u0642\u0642",
    evidenceHeading: "\u0633\u062C\u0644 \u0627\u0644\u0623\u062F\u0644\u0629 \u0648\u0627\u0644\u0625\u0631\u0634\u0627\u062F\u0627\u062A \u0648\u0627\u0644\u0644\u0642\u0637\u0627\u062A \u0648\u062A\u0628\u0627\u062F\u0644 FHIR R4",
    totalDocsLabel: "\u0625\u062C\u0645\u0627\u0644\u064A \u0627\u0644\u062A\u0642\u0627\u0631\u064A\u0631",
    independentStudiesLabel: "\u0627\u0644\u062F\u0631\u0627\u0633\u0627\u062A \u0627\u0644\u0623\u0648\u0644\u064A\u0629 \u0627\u0644\u0645\u0633\u062A\u0642\u0644\u0629 \u0627\u0644\u0646\u0634\u0637\u0629",
    colDocId: "\u0645\u0639\u0631\u0641 \u0627\u0644\u062A\u0642\u0631\u064A\u0631",
    colStudyId: "\u0645\u0639\u0631\u0641 \u0627\u0644\u062F\u0631\u0627\u0633\u0629",
    colPopulation: "\u0627\u0644\u0641\u0626\u0629",
    colStanding: "\u062D\u0627\u0644\u0629 \u0627\u0644\u0646\u0634\u0631",
    colRights: "\u0627\u0644\u062D\u0642\u0648\u0642",
    colDigest: "\u0628\u0635\u0645\u0629 SHA-256",
    guidelinesHeading: "\u062A\u062D\u062F\u064A\u062B \u0627\u0644\u0625\u0631\u0634\u0627\u062F\u0627\u062A \u0648\u0644\u0642\u0637\u0627\u062A \u0627\u0644\u0623\u062F\u0644\u0629 \u0648\u0628\u0648\u0627\u0628\u0629 FHIR R4 \u0627\u0644\u0628\u062D\u062B\u064A\u0629",
    activeGuidelinesLabel: "\u0627\u0644\u0625\u0631\u0634\u0627\u062F\u0627\u062A \u0627\u0644\u0646\u0634\u0637\u0629",
    supersededGuidelinesLabel: "\u0627\u0644\u0625\u0631\u0634\u0627\u062F\u0627\u062A \u0627\u0644\u0645\u0633\u062A\u0628\u062F\u0644\u0629",
    issuerConflictsLabel: "\u062A\u0639\u0627\u0631\u0636\u0627\u062A \u062C\u0647\u0627\u062A \u0627\u0644\u0625\u0635\u062F\u0627\u0631 \u0627\u0644\u0646\u0634\u0637\u0629",
    snapshotReproductionLabel: "\u0625\u0639\u0627\u062F\u0629 \u0625\u0646\u062A\u0627\u062C \u0627\u0644\u0644\u0642\u0637\u0629 (\u0646\u0634\u0637 / \u0645\u0633\u062D\u0648\u0628)",
    fhirResearchGateLabel: "\u0645\u0648\u0627\u0631\u062F FHIR R4 \u0627\u0644\u0628\u062D\u062B\u064A\u0629 \u0627\u0644\u0645\u0648\u062B\u0642\u0629 (\u062D\u0638\u0631 \u0627\u0644\u0645\u0631\u064A\u0636 \u0627\u0644\u0633\u0631\u064A\u0631\u064A)",
    ucumSubsetLabel: "\u0631\u0645\u0648\u0632 \u0648\u062D\u062F\u0627\u062A UCUM \u0627\u0644\u0645\u0639\u062A\u0645\u062F\u0629",
    reviewHeading: "\u0645\u0633\u0627\u062D\u0629 \u0627\u0644\u0645\u0631\u0627\u062C\u0639\u0629 \u0627\u0644\u0645\u0646\u0647\u062C\u064A\u0629: \u0625\u0632\u0627\u0644\u0629 \u0627\u0644\u062A\u0643\u0631\u0627\u0631 \u0648PRISMA 2020 \u0648GRADE",
    protocolHeading: "\u0628\u0631\u0648\u062A\u0648\u0643\u0648\u0644 \u0627\u0644\u0645\u0631\u0627\u062C\u0639\u0629 \u0627\u0644\u0645\u0642\u0641\u0644",
    protocolVersionLabel: "\u0625\u0635\u062F\u0627\u0631 \u0627\u0644\u0628\u0631\u0648\u062A\u0648\u0643\u0648\u0644",
    auditEventsLabel: "\u0623\u062D\u062F\u0627\u062B \u0627\u0644\u062A\u062F\u0642\u064A\u0642 \u0627\u0644\u0645\u062A\u0633\u0644\u0633\u0644\u0629",
    spanAuditLabel: "\u062A\u062F\u0642\u064A\u0642 \u062A\u062F\u0627\u062E\u0644 \u0627\u0644\u0646\u0637\u0627\u0642\u0627\u062A \u0627\u0644\u0645\u0639\u062A\u0645",
    offsetProjectionLabel: "\u0635\u064A\u063A \u0645\u062D\u0648\u0644\u0627\u062A \u0627\u0644\u0625\u0632\u0627\u062D\u0629 \u0627\u0644\u0645\u062A\u062D\u0642\u0642 \u0645\u0646\u0647\u0627",
    prismaFlowHeading: "\u062A\u062F\u0641\u0642 PRISMA 2020 \u0648\u0627\u0644\u0641\u0631\u0632 \u0627\u0644\u0646\u0634\u0637",
    prismaIdentifiedLabel: "\u0627\u0644\u0633\u062C\u0644\u0627\u062A \u0627\u0644\u0645\u062D\u062F\u062F\u0629",
    prismaDeduplicatedLabel: "\u0628\u0639\u062F \u0625\u0632\u0627\u0644\u0629 \u0627\u0644\u062A\u0643\u0631\u0627\u0631 \u0627\u0644\u0622\u0645\u0646\u0629",
    prismaScreenedLabel: "\u0627\u0644\u0645\u0641\u062D\u0648\u0635 (\u0645\u0642\u0628\u0648\u0644 / \u0645\u0633\u062A\u0628\u0639\u062F)",
    prismaUncertainPairsLabel: "\u0623\u0632\u0648\u0627\u062C \u0645\u062D\u0627\u0644\u0629 \u0644\u0645\u0631\u0627\u062C\u0639\u0629 \u0627\u0644\u0628\u0627\u062D\u062B",
    activeScreeningWssLabel: "\u0648\u0641\u0631 \u0627\u0644\u0639\u0645\u0644 WSS \u0639\u0646\u062F \u0627\u0633\u062A\u062F\u0639\u0627\u0621 0.95",
    activeScreeningNdcgLabel: "\u062C\u0648\u062F\u0629 \u062A\u0631\u062A\u064A\u0628 \u0627\u0644\u0641\u0631\u0632 nDCG",
    extractionsHeading: "\u0627\u0644\u0627\u0633\u062A\u062E\u0644\u0627\u0635\u0627\u062A \u0627\u0644\u0645\u0631\u062A\u0628\u0637\u0629 \u0628\u0627\u0642\u062A\u0628\u0627\u0633 \u062D\u0631\u0641\u064A",
    colOutcome: "\u0627\u0644\u0646\u062A\u064A\u062C\u0629",
    colEstimate: "\u0627\u0644\u062A\u0642\u062F\u064A\u0631 \u0627\u0644\u0645\u0648\u062B\u0642",
    colSpan: "\u0627\u0644\u0646\u0637\u0627\u0642 \u0627\u0644\u062D\u0631\u0641\u064A",
    colState: "\u062D\u0627\u0644\u0629 \u0627\u0644\u0627\u0639\u062A\u0645\u0627\u062F",
    colQuote: "\u0627\u0644\u0627\u0642\u062A\u0628\u0627\u0633 \u0627\u0644\u062D\u0631\u0641\u064A",
    colAction: "\u0625\u062C\u0631\u0627\u0621 \u0627\u0644\u0628\u0627\u062D\u062B",
    confirmExtractionButton: "\u062A\u0623\u0643\u064A\u062F \u0627\u0644\u0645\u0642\u0637\u0639",
    confirmedBadge: "\u0645\u0624\u0643\u062F",
    appraisalHeading: "\u0645\u0644\u062E\u0635 \u0627\u0644\u0646\u062A\u0627\u0626\u062C \u0648\u064A\u0642\u064A\u0646 GRADE",
    certaintyLabel: "\u0645\u0633\u062A\u0648\u0649 \u064A\u0642\u064A\u0646 GRADE",
    confirmGradeButton: "\u062A\u0623\u0643\u064A\u062F \u062A\u0642\u064A\u064A\u0645 GRADE",
    analysisHeading: "\u0627\u0644\u062A\u062D\u0644\u064A\u0644 \u0627\u0644\u062A\u0644\u0648\u064A \u0627\u0644\u0643\u0645\u064A \u0648\u062D\u0632\u0645\u0629 SafeEvidenceBench \u0630\u0627\u062A \u0627\u0644\u0627\u062B\u0646\u064A \u0639\u0634\u0631 \u0642\u0633\u0645\u0627\u064B",
    metaPoolingHeading: "\u062A\u062C\u0645\u064A\u0639 \u0627\u0644\u062A\u0623\u062B\u064A\u0631\u0627\u062A \u0627\u0644\u0639\u0634\u0648\u0627\u0626\u064A\u0629 \u0648\u0628\u0648\u0627\u0628\u0629 \u0627\u0633\u062A\u0642\u0644\u0627\u0644\u064A\u0629 \u0627\u0644\u062F\u0631\u0627\u0633\u0627\u062A",
    estimatorLabel: "\u0627\u0644\u0645\u0642\u062F\u0631 \u0627\u0644\u0625\u062D\u0635\u0627\u0626\u064A",
    pooledEffectLabel: "\u0627\u0644\u062A\u0623\u062B\u064A\u0631 \u0627\u0644\u0645\u0639\u064A\u0627\u0631\u064A \u0627\u0644\u0645\u062C\u0645\u0639 SMD",
    hksjIntervalLabel: "\u0646\u0637\u0627\u0642 HKSJ \u0628\u062A\u0648\u0632\u064A\u0639 t",
    predictionIntervalLabel: "\u0646\u0637\u0627\u0642 \u0627\u0644\u062A\u0646\u0628\u0624",
    heterogeneityI2Label: "\u0646\u0633\u0628\u0629 \u0627\u0644\u062A\u0628\u0627\u064A\u0646 I2 (\u0628\u0644\u0627 \u0648\u062D\u062F\u0627\u062A)",
    cochranQLabel: "\u0625\u062D\u0635\u0627\u0626\u064A\u0629 Q \u0644\u0643\u0648\u0643\u0631\u0627\u0646",
    duplicateStudyRefusedLabel: "\u0631\u0641\u0636 \u062A\u062C\u0645\u064A\u0639 \u0627\u0644\u062F\u0631\u0627\u0633\u0627\u062A \u0627\u0644\u0645\u0643\u0631\u0631\u0629",
    benchHeading: "\u062D\u0632\u0645\u0629 SafeEvidenceBench \u0627\u0644\u062D\u062A\u0645\u064A\u0629 \u0630\u0627\u062A \u0627\u0644\u0627\u062B\u0646\u064A \u0639\u0634\u0631 \u0642\u0633\u0645\u0627\u064B",
    benchDigestLabel: "\u0628\u0635\u0645\u0629 \u0627\u0644\u062D\u0632\u0645\u0629 SHA-256",
    benchSplitsPassedLabel: "\u0627\u062C\u062A\u064A\u0627\u0632 \u062C\u0645\u064A\u0639 \u0628\u0648\u0627\u0628\u0627\u062A \u0627\u0644\u0645\u0639\u064A\u0627\u0631",
    colSplitId: "\u0645\u0639\u0631\u0641 \u0627\u0644\u0642\u0633\u0645",
    colAcceptance: "\u0627\u0644\u0628\u0648\u0627\u0628\u0629",
    colLangSlice: "\u0627\u0644\u0644\u063A\u0627\u062A",
    colMetricKey: "\u0627\u0644\u0645\u0642\u064A\u0627\u0633 \u0627\u0644\u0631\u0626\u064A\u0633\u064A",
    colMetricValue: "\u0627\u0644\u0642\u064A\u0645\u0629 \u0627\u0644\u0645\u0642\u0627\u0633\u0629",
    packsHeading: "\u062D\u0632\u0645 \u0627\u0644\u0623\u062F\u0644\u0629 \u0627\u0644\u0645\u0648\u0642\u0639\u0629 \u0648\u0645\u0646\u0639 \u0627\u0644\u062A\u0631\u0627\u062C\u0639",
    validityEpochLabel: "\u062D\u0642\u0628\u0629 \u0627\u0644\u0635\u0644\u0627\u062D\u064A\u0629 \u0627\u0644\u0646\u0634\u0637\u0629",
    rightsGrantLabel: "\u0625\u0635\u062F\u0627\u0631 \u062A\u0635\u0631\u064A\u062D \u0627\u0644\u062D\u0642\u0648\u0642",
    packIdLabel: "\u0628\u064A\u0627\u0646 \u0627\u0644\u062D\u0632\u0645\u0629 \u0627\u0644\u0645\u0642\u0628\u0648\u0644\u0629",
    signedPackVerifiedLabel: "\u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u062A\u0648\u0642\u064A\u0639 Ed25519 \u0644\u0644\u062D\u0632\u0645\u0629",
    antiRollbackVerifiedLabel: "\u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u0645\u0646\u0639 \u0627\u0644\u062A\u0631\u0627\u062C\u0639 \u0641\u064A \u0627\u0644\u062D\u0642\u0628\u0629",
    admissibleDocsHeading: "\u0627\u0644\u062A\u0642\u0627\u0631\u064A\u0631 \u0627\u0644\u0645\u0642\u0628\u0648\u0644\u0629 \u0641\u064A \u0627\u0644\u062D\u0632\u0645\u0629",
    excludedPackHeading: "\u0627\u0644\u0645\u0633\u062A\u0628\u0639\u062F \u0645\u0646 \u0628\u0646\u0627\u0621 \u0627\u0644\u062D\u0632\u0645\u0629",
    privacyHeading: "\u0627\u0644\u062E\u0635\u0648\u0635\u064A\u0629 \u0627\u0644\u0645\u062D\u0644\u064A\u0629 \u0648\u0648\u0633\u064A\u0637 \u0627\u0644\u0634\u0628\u0643\u0629 \u0648\u0639\u0632\u0644 \u0627\u0644\u0646\u0638\u0627\u0645 \u0648\u062D\u0627\u0644\u0629 \u0627\u0644\u062A\u0623\u0647\u064A\u0644",
    networkPostureLabel: "\u0648\u0636\u0639 \u0627\u0644\u0634\u0628\u0643\u0629 \u0623\u062B\u0646\u0627\u0621 \u0627\u0644\u062A\u0634\u063A\u064A\u0644",
    httpClientsLabel: "\u0648\u062C\u0648\u062F \u0639\u0645\u0644\u0627\u0621 HTTP \u0641\u064A \u0627\u0644\u0646\u0648\u0627\u0629",
    brokerLockedDenialLabel: "\u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u062D\u0638\u0631 \u0627\u0644\u0634\u0628\u0643\u0629 NetworkLocked",
    egressPreviewReceiptLabel: "\u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u0625\u064A\u0635\u0627\u0644 \u0645\u0639\u0627\u064A\u0646\u0629 \u0627\u0644\u062E\u0631\u0648\u062C TA-30",
    osSandboxLabel: "\u0622\u0644\u064A\u0629 \u0639\u0632\u0644 \u0627\u0644\u0639\u0645\u0644\u064A\u0627\u062A \u0639\u0644\u0649 \u0646\u0638\u0627\u0645 \u0627\u0644\u062A\u0634\u063A\u064A\u0644",
    vaultDomainLabel: "\u0646\u0637\u0627\u0642 \u062A\u0634\u0641\u064A\u0631 \u0627\u0644\u062E\u0632\u0646\u0629",
    schemaDigestLabel: "\u0628\u0635\u0645\u0629 \u0645\u062E\u0637\u0637 \u0645\u062E\u0632\u0646 \u0627\u0644\u0625\u062B\u0628\u0627\u062A",
    storeEstablishedLabel: "\u062A\u0623\u0633\u064A\u0633 \u0627\u0644\u062E\u0632\u0646\u0629 \u0627\u0644\u0645\u062D\u0644\u064A\u0629 \u0627\u0644\u0645\u0634\u0641\u0631\u0629",
    recordDoctorLabel: "\u0627\u062C\u062A\u064A\u0627\u0632 \u0641\u062D\u0635 \u0633\u0644\u0627\u0645\u0629 \u0627\u0644\u0633\u062C\u0644\u0627\u062A \u063A\u064A\u0631 \u0627\u0644\u0642\u0627\u0628\u0644\u0629 \u0644\u0644\u062A\u0639\u062F\u064A\u0644",
    mimeQuarantineLabel: "\u062A\u0641\u0639\u064A\u0644 \u0639\u0632\u0644 \u0627\u0644\u0645\u0644\u0641\u0627\u062A \u0627\u0644\u062E\u0628\u064A\u062B\u0629",
    recoveryEnvelopeLabel: "\u062A\u0633\u062C\u064A\u0644 \u0645\u0638\u0631\u0648\u0641 \u0627\u0644\u0627\u0633\u062A\u0631\u062F\u0627\u062F Argon2id",
    privateDataReadyLabel: "\u062C\u0627\u0647\u0632\u064A\u0629 \u0627\u0644\u0628\u064A\u0627\u0646\u0627\u062A \u0627\u0644\u062E\u0627\u0635\u0629 \u0645\u0639\u062A\u0645\u062F\u0629",
    residualRiskHeading: "\u0641\u0626\u0627\u062A \u0627\u0644\u0645\u062E\u0627\u0637\u0631 \u0627\u0644\u0645\u062A\u0628\u0642\u064A\u0629 \u0639\u0644\u0649 \u0645\u0633\u062A\u0648\u0649 \u0627\u0644\u0646\u0638\u0627\u0645",
    incognitoDefaultLabel: "\u0627\u0644\u0648\u0636\u0639 \u0627\u0644\u0645\u0624\u0642\u062A \u0644\u0639\u0627\u0631\u0636 \u0627\u0644\u0648\u064A\u0628",
    outboundOptInLabel: "\u0627\u0644\u0645\u0648\u0627\u0641\u0642\u0629 \u0627\u0644\u0627\u0641\u062A\u0631\u0627\u0636\u064A\u0629 \u0644\u0644\u0645\u062A\u0627\u0628\u0639\u0629 \u0627\u0644\u062E\u0627\u0631\u062C\u064A\u0629",
    clinicalAuthorizedLabel: "\u0627\u0644\u062A\u0635\u0631\u064A\u062D \u0628\u0627\u0644\u0627\u0633\u062A\u062E\u062F\u0627\u0645 \u0627\u0644\u0633\u0631\u064A\u0631\u064A",
    qualificationAxesHeading: "\u0625\u0642\u0631\u0627\u0631 \u0627\u0644\u0634\u0641\u0627\u0641\u064A\u0629 \u0641\u064A \u0627\u0644\u062A\u0623\u0647\u064A\u0644 (V1.7)",
    completedEngineeringAxisLabel: "\u0627\u0643\u062A\u0645\u0627\u0644 \u0627\u0644\u062A\u0646\u0641\u064A\u0630 \u0627\u0644\u0647\u0646\u062F\u0633\u064A",
    independentlyVerifiedAxisLabel: "\u0627\u0644\u062A\u062D\u0642\u0642 \u0627\u0644\u0645\u0633\u062A\u0642\u0644 \u0639\u0628\u0631 \u0644\u062C\u0646\u0629 \u0627\u0644\u0645\u0631\u0627\u062C\u0639\u0629 \u0648\u0627\u062E\u062A\u0628\u0627\u0631\u0627\u062A CI \u0627\u0644\u0645\u062A\u0639\u062F\u062F\u0629",
    aiSecurityAxisLabel: "\u0627\u0644\u062A\u0623\u0647\u064A\u0644 \u0627\u0644\u0623\u0645\u0646\u064A \u0628\u0627\u0644\u0630\u0643\u0627\u0621 \u0627\u0644\u0627\u0635\u0637\u0646\u0627\u0639\u064A \u0645\u0641\u0639\u0644",
    automatedEvalAxisLabel: "\u0627\u0644\u062A\u0642\u064A\u064A\u0645 \u0627\u0644\u0639\u0644\u0645\u064A \u0627\u0644\u0622\u0644\u064A \u0645\u0641\u0639\u0644",
    researchReleaseAxisLabel: "\u062A\u0623\u0647\u064A\u0644 \u0625\u0635\u062F\u0627\u0631 \u0627\u0644\u0628\u062D\u062B \u0645\u0641\u0639\u0644 (\u062D\u0632\u0645\u0629 \u0645\u062D\u0644\u064A\u0629)",
    clinicalValidationAxisLabel: "\u0627\u0643\u062A\u0645\u0627\u0644 \u0627\u0644\u062A\u062D\u0642\u0642 \u0627\u0644\u0633\u0631\u064A\u0631\u064A \u0627\u0644\u0645\u062D\u0643\u0645 \u0645\u0646 \u0627\u0644\u0623\u0637\u0628\u0627\u0621",
    regulatoryAxisLabel: "\u0645\u0646\u062D \u0627\u0644\u062A\u0631\u062E\u064A\u0635 \u0627\u0644\u062A\u0646\u0638\u064A\u0645\u064A \u0644\u0644\u0623\u062C\u0647\u0632\u0629 \u0627\u0644\u0637\u0628\u064A\u0629",
    humanSecurityAxisLabel: "\u0627\u0643\u062A\u0645\u0627\u0644 \u0627\u0644\u0645\u0631\u0627\u062C\u0639\u0629 \u0627\u0644\u0623\u0645\u0646\u064A\u0629 \u0627\u0644\u0628\u0634\u0631\u064A\u0629 \u0627\u0644\u0645\u0633\u062A\u0642\u0644\u0629",
    osCodeSignedAxisLabel: "\u0627\u0643\u062A\u0645\u0627\u0644 \u062A\u0648\u0642\u064A\u0639 \u0634\u0647\u0627\u062F\u0629 \u0646\u0638\u0627\u0645 \u0627\u0644\u062A\u0634\u063A\u064A\u0644 \u0627\u0644\u062E\u0627\u0631\u062C\u064A\u0629",
    yesValue: "\u0646\u0639\u0645",
    noValue: "\u0644\u0627",
    outcomes: {
      ANSWER: "\u0625\u062C\u0627\u0628\u0629",
      ANSWER_WITH_CAUTION: "\u0625\u062C\u0627\u0628\u0629 \u0645\u0639 \u062A\u0646\u0628\u064A\u0647",
      ASK_MORE: "\u064A\u0644\u0632\u0645 \u0645\u0632\u064A\u062F \u0645\u0646 \u0627\u0644\u0645\u0639\u0644\u0648\u0645\u0627\u062A",
      CONFLICT: "\u062A\u0639\u0627\u0631\u0636 \u0641\u064A \u0627\u0644\u0623\u062F\u0644\u0629",
      ABSTAIN: "\u0644\u0645 \u062A\u064F\u0642\u062F\u0651\u064E\u0645 \u0625\u062C\u0627\u0628\u0629",
      ESCALATE: "\u064A\u062A\u0637\u0644\u0628 \u0645\u0631\u0627\u062C\u0639\u0629 \u0627\u0644\u0637\u0628\u064A\u0628",
      BLOCKED: "\u0645\u062D\u062C\u0648\u0628",
    },
    reasons: {
      SECURITY_DENIED: "\u0631\u0641\u0636\u062A \u0633\u064A\u0627\u0633\u0629 \u0627\u0644\u0623\u0645\u0627\u0646 \u0647\u0630\u0627 \u0627\u0644\u0637\u0644\u0628.",
      RIGHTS_UNRESOLVED: "\u062D\u0642\u0648\u0642 \u0627\u0633\u062A\u062E\u062F\u0627\u0645 \u0627\u0644\u0645\u0635\u062F\u0631 \u063A\u064A\u0631 \u0645\u062B\u0628\u062A\u0629.",
      SOURCE_UNAVAILABLE: "\u0623\u062D\u062F \u0627\u0644\u0645\u0635\u0627\u062F\u0631 \u0627\u0644\u0645\u0637\u0644\u0648\u0628\u0629 \u063A\u064A\u0631 \u0645\u062A\u0627\u062D.",
      SOURCE_INVALID_OR_RETRACTED: "\u0623\u062D\u062F \u0627\u0644\u0645\u0635\u0627\u062F\u0631 \u0627\u0644\u0645\u0637\u0644\u0648\u0628\u0629 \u063A\u064A\u0631 \u0635\u0627\u0644\u062D \u0623\u0648 \u0645\u0633\u062D\u0648\u0628.",
      EVIDENCE_INSUFFICIENT: "\u062A\u0639\u0630\u0631\u062A \u0627\u0644\u0625\u062C\u0627\u0628\u0629 \u0645\u0646 \u0627\u0644\u0623\u062F\u0644\u0629 \u0627\u0644\u0645\u062A\u0627\u062D\u0629.",
      MISSING_CRITICAL_CONTEXT: "\u064A\u0646\u0642\u0635 \u0627\u0644\u0633\u0624\u0627\u0644 \u0633\u064A\u0627\u0642 \u062C\u0648\u0647\u0631\u064A \u0645\u062B\u0644 \u0627\u0644\u0641\u0626\u0629 \u0627\u0644\u0633\u0643\u0627\u0646\u064A\u0629.",
      APPLICABILITY_UNRESOLVED: "\u0642\u062F \u0644\u0627 \u062A\u0646\u0637\u0628\u0642 \u0627\u0644\u0623\u062F\u0644\u0629 \u0639\u0644\u0649 \u0647\u0630\u0647 \u0627\u0644\u0641\u0626\u0629.",
      MATERIAL_CONTRADICTION: "\u062A\u062A\u0639\u0627\u0631\u0636 \u0627\u0644\u0645\u0635\u0627\u062F\u0631 \u0641\u064A \u0646\u0642\u0637\u0629 \u062C\u0648\u0647\u0631\u064A\u0629.",
      TOOL_FAILURE: "\u062A\u0639\u0630\u0631 \u0625\u062A\u0645\u0627\u0645 \u062E\u0637\u0648\u0629 \u0645\u0637\u0644\u0648\u0628\u0629 \u0644\u0630\u0644\u0643 \u0644\u0645 \u062A\u064F\u0639\u0631\u0636 \u0625\u062C\u0627\u0628\u0629.",
      TIME_BUDGET_EXHAUSTED: "\u0627\u0646\u062A\u0647\u062A \u0627\u0644\u0645\u0647\u0644\u0629 \u0627\u0644\u0632\u0645\u0646\u064A\u0629 \u0627\u0644\u0645\u062D\u062F\u062F\u0629.",
      CLINICIAN_AUTHORITY_REQUIRED: "\u064A\u062A\u0637\u0644\u0628 \u0647\u0630\u0627 \u0642\u0631\u0627\u0631 \u0637\u0628\u064A\u0628 \u0645\u062E\u062A\u0635.",
      POST_VERIFICATION_FAILED: "\u0641\u0634\u0644 \u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u0627\u0644\u0625\u062C\u0627\u0628\u0629 \u0644\u0630\u0644\u0643 \u0644\u0645 \u062A\u064F\u0639\u0631\u0636.",
      PROOF_RACE_INVALIDATED: "\u062A\u063A\u064A\u0631\u062A \u0627\u0644\u0635\u0644\u0627\u062D\u064A\u0629 \u0623\u062B\u0646\u0627\u0621 \u0627\u0644\u062A\u062D\u0642\u0642 \u0644\u0630\u0644\u0643 \u062D\u064F\u062C\u0628\u062A \u0627\u0644\u0625\u062C\u0627\u0628\u0629.",
      CURRENTNESS_UNKNOWN: "\u062D\u062F\u0627\u062B\u0629 \u0647\u0630\u0647 \u0627\u0644\u0625\u062C\u0627\u0628\u0629 \u063A\u064A\u0631 \u0645\u0639\u0631\u0648\u0641\u0629.",
      UNSUPPORTED_LANGUAGE: "\u0647\u0630\u0647 \u0627\u0644\u0644\u063A\u0629 \u063A\u064A\u0631 \u0645\u0641\u0639\u0644\u0629 \u0641\u064A \u0645\u0633\u0627\u0631 \u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645 \u0628\u0639\u062F.",
      NONE: "",
    },
    funnelLabels: {
      indexed: "\u0645\u0641\u0647\u0631\u0633",
      retrieved: "\u0645\u0633\u062A\u0631\u062C\u0639",
      citable: "\u0642\u0627\u0628\u0644 \u0644\u0644\u0627\u0633\u062A\u0634\u0647\u0627\u062F",
      rightsAdmissible: "\u0645\u0642\u0628\u0648\u0644 \u0627\u0644\u062D\u0642\u0648\u0642",
      applicable: "\u0645\u0646\u0637\u0628\u0642",
      independentStudies: "\u062F\u0631\u0627\u0633\u0627\u062A \u0645\u0633\u062A\u0642\u0644\u0629",
      verifiedClaims: "\u0627\u062F\u0639\u0627\u0621\u0627\u062A \u0645\u0648\u062B\u0642\u0629",
    },
    certaintyLevels: {
      VERY_LOW: "\u0645\u0646\u062E\u0641\u0636 \u062C\u062F\u0627\u064B",
      LOW: "\u0645\u0646\u062E\u0641\u0636",
      MODERATE: "\u0645\u062A\u0648\u0633\u0637",
      HIGH: "\u0645\u0631\u062A\u0641\u0639",
    },
  },
};
