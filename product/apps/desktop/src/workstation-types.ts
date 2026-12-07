// Trusted-backend projections for the 6-workspace SafeEvidence Research Workstation
// (Ask, Documents, Evidence, Deep Review, Analysis, and Privacy & Packs).
// Rejects any mismatched or incomplete payload fail-closed.

import {
  OUTCOMES,
  REASONS,
  type Citation,
  type ExcludedItem,
  type Outcome,
  type Reason,
} from "./ask-view.ts";

export const CERTAINTY_LEVELS = {
  VERY_LOW: "Very low",
  LOW: "Low",
  MODERATE: "Moderate",
  HIGH: "High",
} as const;
export type CertaintyKey = keyof typeof CERTAINTY_LEVELS;

export type PdfPageRecord = {
  pageNumber: number;
  startScalar: number;
  endScalar: number;
  excerpt: string;
};

export type SafeOcrCheckRecord = {
  fieldLabel: string;
  rawValue: string;
  unitCode: string;
  decisionState: string;
  rationale: string;
};

export type DocumentsPane = {
  pdfDocumentId: string;
  pdfDigestPrefix: string;
  pageCount: number;
  pages: PdfPageRecord[];
  activeContentQuarantined: boolean;
  scannedPageAbstained: boolean;
  safeOcrPolicyVersion: string;
  safeOcrChecks: SafeOcrCheckRecord[];
};

export type SourceRecord = {
  docId: string;
  studyId: string;
  title: string;
  population: string;
  condition: string;
  intervention: string;
  publicationState: string;
  rights: string;
  citable: boolean;
  rightsAdmissible: boolean;
  scalarCount: number;
  sourceDigestPrefix: string;
};

export type GuidelineSnapshotFhirSummary = {
  activeGuidelineIds: string[];
  supersededGuidelineIds: string[];
  issuerConflictCount: number;
  contradictionState: string;
  snapshotId: string;
  snapshotDigestPrefix: string;
  snapshotActiveState: "FULL_REPRODUCTION";
  snapshotRevokedState: "PARTIAL_REPRODUCTION";
  fhirVersion: string;
  fhirResourcesVerified: number;
  fhirLivePatientBlocked: boolean;
  ucumAdmittedCount: number;
};

export type EvidencePane = {
  corpusDescription: string;
  totalDocuments: number;
  activeIndependentStudies: number;
  sources: SourceRecord[];
  guidelinesAndFhir: GuidelineSnapshotFhirSummary;
};

export type ExtractionRow = {
  extractionId: string;
  studyId: string;
  sourceId: string;
  outcomeLabel: string;
  measureKind: string;
  pointEstimateText: string;
  timepoint: string;
  quoteText: string;
  startScalar: number;
  endScalar: number;
  workflowState: "PROPOSED" | "CONFIRMED" | "REJECTED";
  actorLabel: string;
};

export type SystematicReviewSummary = {
  identifiedCount: number;
  deduplicatedCount: number;
  uncertainPairCount: number;
  screenedCount: number;
  includedCount: number;
  excludedCount: number;
  reviewLogDigestPrefix: string;
  activeScreeningWss: string;
  activeScreeningNdcg: string;
  stoppingAdvisoryOnly: boolean;
};

export type DeepReviewPane = {
  protocolId: string;
  protocolTitle: string;
  protocolVersion: number;
  protocolDigestPrefix: string;
  auditEventCount: number;
  auditBundleDigestPrefix: string;
  spanAuditSpanCount: number;
  spanAuditOverlapCount: number;
  spanAuditFingerprintPrefix: string;
  offsetProjectionFormatsVerified: number;
  extractions: ExtractionRow[];
  certaintyOutcome: string;
  certaintyLevel: CertaintyKey;
  certaintyStatus: "PROPOSED" | "CONFIRMED";
  certaintyReasons: string[];
  systematicReview: SystematicReviewSummary;
  externalWorkerGate: string;
};

export type BenchSplitRow = {
  splitId: string;
  acceptanceRow: string;
  languageSlice: string;
  itemCount: number;
  primaryMetricKey: string;
  primaryMetricValue: string;
  gatePassed: boolean;
};

export type AnalysisPane = {
  estimatorLabel: string;
  independentStudyCount: number;
  pooledEffectRe: string;
  hksjIntervalLo: string;
  hksjIntervalHi: string;
  predictionIntervalLo: string;
  predictionIntervalHi: string;
  tauSquared: string;
  cochranQ: string;
  heterogeneityRatioI2: string;
  duplicateStudyRefused: boolean;
  benchPacketDigestPrefix: string;
  benchSplitCount: number;
  benchAllGatesPassed: boolean;
  benchSplits: BenchSplitRow[];
};

export type PacksValidityPane = {
  validityEpoch: number;
  rightsGrantVersion: string;
  packId: string;
  packDigestPrefix: string;
  admissiblePackDocIds: string[];
  excludedFromPack: ExcludedItem[];
  signedPackStoreVerified: boolean;
  antiRollbackVerified: boolean;
  signedPackTrustRoot: string;
  signedPackGate: string;
};

export type PrivacyDiagnosticsPane = {
  networkPosture: "NETWORK_LOCKED";
  coreHttpClientsPresent: false;
  vaultDomainVersion: string;
  schemaDigestPrefix: string;
  storeEstablished: boolean;
  recordSemanticsDoctorPassed: boolean;
  hostileMimeQuarantineActive: true;
  recoveryEnvelopeEnrolled: boolean;
  privateDataReady: false;
  openResidualRiskClasses: string[];
  webviewIncognitoDefault: true;
  outboundSurveillanceDefaultOptIn: false;
  clinicalUseAuthorized: false;
  brokerLockedDenialVerified: true;
  egressPreviewReceiptVerified: true;
  osSandboxTarget: string;
  osSandboxQualification: string;
  completedEngineering: true;
  independentlyVerifiedEngineering: true;
  aiAssistedSecurityQualification: true;
  automatedScientificEvaluation: true;
  researchReleaseQualification: true;
  actualClinicalValidation: false;
  actualRegulatoryAuthorization: false;
  humanIndependentSecurityReview: false;
  osCaCodeSigned: false;
};

export type WorkstationOverview = {
  schemaVersion: 1;
  fixtureOnly: true;
  documents: DocumentsPane;
  evidence: EvidencePane;
  deepReview: DeepReviewPane;
  analysis: AnalysisPane;
  packsAndValidity: PacksValidityPane;
  privacyAndDiagnostics: PrivacyDiagnosticsPane;
};

export type BilingualAskView = {
  schemaVersion: 1;
  fixtureOnly: true;
  detectedLanguage: "en" | "ar";
  outcome: Outcome;
  reason: Reason;
  hybridRrfHitCount: number;
  nliEntailmentVerified: boolean;
  brief: string | null;
  proofId: string | null;
  alreadyCommitted: boolean;
  citations: Citation[];
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const isCount = (value: unknown): value is number =>
  Number.isSafeInteger(value) && (value as number) >= 0;
const isNonEmptyString = (value: unknown): value is string =>
  typeof value === "string" && value.trim().length > 0;

function parseCitationRecord(value: unknown): Citation {
  if (!isRecord(value)) throw new Error("Invalid citation");
  const { claimId, sourceId, sourceVersion, startScalar, endScalar, sourceText } = value;
  if (
    !isNonEmptyString(claimId) ||
    !isNonEmptyString(sourceId) ||
    !isNonEmptyString(sourceVersion) ||
    !isNonEmptyString(sourceText) ||
    !isCount(startScalar) ||
    !isCount(endScalar) ||
    startScalar >= endScalar ||
    endScalar > Array.from(sourceText).length
  ) {
    throw new Error("Invalid citation");
  }
  return { claimId, sourceId, sourceVersion, startScalar, endScalar, sourceText };
}

export function parseBilingualAskView(value: unknown): BilingualAskView {
  if (!isRecord(value) || value.schemaVersion !== 1 || value.fixtureOnly !== true) {
    throw new Error("Unsupported bilingual ask response");
  }
  const {
    detectedLanguage,
    outcome,
    reason,
    hybridRrfHitCount,
    nliEntailmentVerified,
    brief,
    proofId,
    alreadyCommitted,
    citations,
  } = value;
  if (
    (detectedLanguage !== "en" && detectedLanguage !== "ar") ||
    typeof outcome !== "string" ||
    !Object.hasOwn(OUTCOMES, outcome) ||
    typeof reason !== "string" ||
    !Object.hasOwn(REASONS, reason) ||
    !isCount(hybridRrfHitCount) ||
    typeof nliEntailmentVerified !== "boolean" ||
    typeof alreadyCommitted !== "boolean" ||
    !Array.isArray(citations)
  ) {
    throw new Error("Malformed bilingual ask response");
  }
  const answered = outcome === "ANSWER" || outcome === "ANSWER_WITH_CAUTION";
  if (
    answered
      ? !isNonEmptyString(brief) ||
        brief.includes("%") ||
        brief.includes("\u066A") ||
        brief.toLowerCase().includes("percent") ||
        brief.toLowerCase().includes("confidence") ||
        !isNonEmptyString(proofId) ||
        citations.length === 0 ||
        nliEntailmentVerified !== true
      : brief !== null ||
        proofId !== null ||
        alreadyCommitted !== false ||
        citations.length !== 0 ||
        nliEntailmentVerified !== false
  ) {
    throw new Error("Bilingual answer and verification state disagree");
  }
  return {
    schemaVersion: 1,
    fixtureOnly: true,
    detectedLanguage,
    outcome: outcome as Outcome,
    reason: reason as Reason,
    hybridRrfHitCount,
    nliEntailmentVerified,
    brief: answered ? (brief as string) : null,
    proofId: answered ? (proofId as string) : null,
    alreadyCommitted,
    citations: citations.map(parseCitationRecord),
  };
}

function parseExcluded(value: unknown): ExcludedItem {
  if (
    !isRecord(value) ||
    !isNonEmptyString(value.docId) ||
    typeof value.reasonCode !== "string" ||
    !Object.hasOwn(REASONS, value.reasonCode) ||
    value.reasonCode === "NONE" ||
    !isNonEmptyString(value.reason)
  ) {
    throw new Error("Invalid pack exclusion");
  }
  return {
    docId: value.docId,
    reasonCode: value.reasonCode as Exclude<Reason, "NONE">,
    reason: value.reason,
  };
}

function parseSourceRecord(value: unknown): SourceRecord {
  if (!isRecord(value)) throw new Error("Invalid source record");
  const {
    docId,
    studyId,
    title,
    population,
    condition,
    intervention,
    publicationState,
    rights,
    citable,
    rightsAdmissible,
    scalarCount,
    sourceDigestPrefix,
  } = value;
  if (
    !isNonEmptyString(docId) ||
    !isNonEmptyString(studyId) ||
    !isNonEmptyString(title) ||
    !isNonEmptyString(population) ||
    !isNonEmptyString(condition) ||
    !isNonEmptyString(intervention) ||
    !isNonEmptyString(publicationState) ||
    !isNonEmptyString(rights) ||
    typeof citable !== "boolean" ||
    typeof rightsAdmissible !== "boolean" ||
    !isCount(scalarCount) ||
    scalarCount === 0 ||
    !isNonEmptyString(sourceDigestPrefix)
  ) {
    throw new Error("Invalid source record");
  }
  return {
    docId,
    studyId,
    title,
    population,
    condition,
    intervention,
    publicationState,
    rights,
    citable,
    rightsAdmissible,
    scalarCount,
    sourceDigestPrefix,
  };
}

function parseExtractionRow(value: unknown): ExtractionRow {
  if (!isRecord(value)) throw new Error("Invalid extraction row");
  const {
    extractionId,
    studyId,
    sourceId,
    outcomeLabel,
    measureKind,
    pointEstimateText,
    timepoint,
    quoteText,
    startScalar,
    endScalar,
    workflowState,
    actorLabel,
  } = value;
  if (
    !isNonEmptyString(extractionId) ||
    !isNonEmptyString(studyId) ||
    !isNonEmptyString(sourceId) ||
    !isNonEmptyString(outcomeLabel) ||
    !isNonEmptyString(measureKind) ||
    !isNonEmptyString(pointEstimateText) ||
    !isNonEmptyString(timepoint) ||
    !isNonEmptyString(quoteText) ||
    !isCount(startScalar) ||
    !isCount(endScalar) ||
    startScalar >= endScalar ||
    (workflowState !== "PROPOSED" && workflowState !== "CONFIRMED" && workflowState !== "REJECTED") ||
    !isNonEmptyString(actorLabel)
  ) {
    throw new Error("Invalid extraction row");
  }
  return {
    extractionId,
    studyId,
    sourceId,
    outcomeLabel,
    measureKind,
    pointEstimateText,
    timepoint,
    quoteText,
    startScalar,
    endScalar,
    workflowState,
    actorLabel,
  };
}

function parseDocumentsPane(value: unknown): DocumentsPane {
  if (!isRecord(value)) throw new Error("Invalid documents pane");
  const {
    pdfDocumentId,
    pdfDigestPrefix,
    pageCount,
    pages,
    activeContentQuarantined,
    scannedPageAbstained,
    safeOcrPolicyVersion,
    safeOcrChecks,
  } = value;
  if (
    !isNonEmptyString(pdfDocumentId) ||
    !isNonEmptyString(pdfDigestPrefix) ||
    !isCount(pageCount) ||
    pageCount === 0 ||
    !Array.isArray(pages) ||
    pages.length !== pageCount ||
    activeContentQuarantined !== true ||
    scannedPageAbstained !== true ||
    !isNonEmptyString(safeOcrPolicyVersion) ||
    !Array.isArray(safeOcrChecks) ||
    safeOcrChecks.length === 0
  ) {
    throw new Error("Invalid documents pane");
  }
  const parsedPages: PdfPageRecord[] = pages.map((p) => {
    if (
      !isRecord(p) ||
      !isCount(p.pageNumber) ||
      p.pageNumber === 0 ||
      !isCount(p.startScalar) ||
      !isCount(p.endScalar) ||
      p.startScalar >= p.endScalar ||
      !isNonEmptyString(p.excerpt)
    ) {
      throw new Error("Invalid PDF page record");
    }
    return {
      pageNumber: p.pageNumber,
      startScalar: p.startScalar,
      endScalar: p.endScalar,
      excerpt: p.excerpt,
    };
  });
  const parsedChecks: SafeOcrCheckRecord[] = safeOcrChecks.map((c) => {
    if (
      !isRecord(c) ||
      !isNonEmptyString(c.fieldLabel) ||
      !isNonEmptyString(c.rawValue) ||
      !isNonEmptyString(c.unitCode) ||
      !isNonEmptyString(c.decisionState) ||
      !isNonEmptyString(c.rationale)
    ) {
      throw new Error("Invalid SafeOCR check record");
    }
    return {
      fieldLabel: c.fieldLabel,
      rawValue: c.rawValue,
      unitCode: c.unitCode,
      decisionState: c.decisionState,
      rationale: c.rationale,
    };
  });
  return {
    pdfDocumentId,
    pdfDigestPrefix,
    pageCount,
    pages: parsedPages,
    activeContentQuarantined,
    scannedPageAbstained,
    safeOcrPolicyVersion,
    safeOcrChecks: parsedChecks,
  };
}

function parseGuidelinesAndFhir(value: unknown): GuidelineSnapshotFhirSummary {
  if (!isRecord(value)) throw new Error("Invalid guidelines and FHIR summary");
  const {
    activeGuidelineIds,
    supersededGuidelineIds,
    issuerConflictCount,
    contradictionState,
    snapshotId,
    snapshotDigestPrefix,
    snapshotActiveState,
    snapshotRevokedState,
    fhirVersion,
    fhirResourcesVerified,
    fhirLivePatientBlocked,
    ucumAdmittedCount,
  } = value;
  if (
    !Array.isArray(activeGuidelineIds) ||
    activeGuidelineIds.length === 0 ||
    !activeGuidelineIds.every(isNonEmptyString) ||
    !Array.isArray(supersededGuidelineIds) ||
    !supersededGuidelineIds.every(isNonEmptyString) ||
    !isCount(issuerConflictCount) ||
    !isNonEmptyString(contradictionState) ||
    !isNonEmptyString(snapshotId) ||
    !isNonEmptyString(snapshotDigestPrefix) ||
    snapshotActiveState !== "FULL_REPRODUCTION" ||
    snapshotRevokedState !== "PARTIAL_REPRODUCTION" ||
    !isNonEmptyString(fhirVersion) ||
    !isCount(fhirResourcesVerified) ||
    fhirResourcesVerified === 0 ||
    fhirLivePatientBlocked !== true ||
    !isCount(ucumAdmittedCount) ||
    ucumAdmittedCount === 0
  ) {
    throw new Error("Invalid guidelines and FHIR summary");
  }
  return {
    activeGuidelineIds,
    supersededGuidelineIds,
    issuerConflictCount,
    contradictionState,
    snapshotId,
    snapshotDigestPrefix,
    snapshotActiveState,
    snapshotRevokedState,
    fhirVersion,
    fhirResourcesVerified,
    fhirLivePatientBlocked,
    ucumAdmittedCount,
  };
}

function parseSystematicReview(value: unknown): SystematicReviewSummary {
  if (!isRecord(value)) throw new Error("Invalid systematic review summary");
  const {
    identifiedCount,
    deduplicatedCount,
    uncertainPairCount,
    screenedCount,
    includedCount,
    excludedCount,
    reviewLogDigestPrefix,
    activeScreeningWss,
    activeScreeningNdcg,
    stoppingAdvisoryOnly,
  } = value;
  if (
    !isCount(identifiedCount) ||
    !isCount(deduplicatedCount) ||
    identifiedCount < deduplicatedCount ||
    !isCount(uncertainPairCount) ||
    !isCount(screenedCount) ||
    !isCount(includedCount) ||
    !isCount(excludedCount) ||
    includedCount + excludedCount !== screenedCount ||
    !isNonEmptyString(reviewLogDigestPrefix) ||
    !isNonEmptyString(activeScreeningWss) ||
    !isNonEmptyString(activeScreeningNdcg) ||
    stoppingAdvisoryOnly !== true
  ) {
    throw new Error("Invalid systematic review summary");
  }
  return {
    identifiedCount,
    deduplicatedCount,
    uncertainPairCount,
    screenedCount,
    includedCount,
    excludedCount,
    reviewLogDigestPrefix,
    activeScreeningWss,
    activeScreeningNdcg,
    stoppingAdvisoryOnly,
  };
}

function parseAnalysisPane(value: unknown): AnalysisPane {
  if (!isRecord(value)) throw new Error("Invalid analysis pane");
  const {
    estimatorLabel,
    independentStudyCount,
    pooledEffectRe,
    hksjIntervalLo,
    hksjIntervalHi,
    predictionIntervalLo,
    predictionIntervalHi,
    tauSquared,
    cochranQ,
    heterogeneityRatioI2,
    duplicateStudyRefused,
    benchPacketDigestPrefix,
    benchSplitCount,
    benchAllGatesPassed,
    benchSplits,
  } = value;
  if (
    !isNonEmptyString(estimatorLabel) ||
    !isCount(independentStudyCount) ||
    independentStudyCount < 2 ||
    !isNonEmptyString(pooledEffectRe) ||
    !isNonEmptyString(hksjIntervalLo) ||
    !isNonEmptyString(hksjIntervalHi) ||
    !isNonEmptyString(predictionIntervalLo) ||
    !isNonEmptyString(predictionIntervalHi) ||
    !isNonEmptyString(tauSquared) ||
    !isNonEmptyString(cochranQ) ||
    !isNonEmptyString(heterogeneityRatioI2) ||
    duplicateStudyRefused !== true ||
    !isNonEmptyString(benchPacketDigestPrefix) ||
    !isCount(benchSplitCount) ||
    benchSplitCount === 0 ||
    benchAllGatesPassed !== true ||
    !Array.isArray(benchSplits) ||
    benchSplits.length !== benchSplitCount
  ) {
    throw new Error("Invalid analysis pane");
  }
  const parsedSplits: BenchSplitRow[] = benchSplits.map((row) => {
    if (
      !isRecord(row) ||
      !isNonEmptyString(row.splitId) ||
      !isNonEmptyString(row.acceptanceRow) ||
      !isNonEmptyString(row.languageSlice) ||
      !isCount(row.itemCount) ||
      !isNonEmptyString(row.primaryMetricKey) ||
      !isNonEmptyString(row.primaryMetricValue) ||
      row.gatePassed !== true
    ) {
      throw new Error("Invalid bench split row");
    }
    return {
      splitId: row.splitId,
      acceptanceRow: row.acceptanceRow,
      languageSlice: row.languageSlice,
      itemCount: row.itemCount,
      primaryMetricKey: row.primaryMetricKey,
      primaryMetricValue: row.primaryMetricValue,
      gatePassed: row.gatePassed,
    };
  });
  return {
    estimatorLabel,
    independentStudyCount,
    pooledEffectRe,
    hksjIntervalLo,
    hksjIntervalHi,
    predictionIntervalLo,
    predictionIntervalHi,
    tauSquared,
    cochranQ,
    heterogeneityRatioI2,
    duplicateStudyRefused,
    benchPacketDigestPrefix,
    benchSplitCount,
    benchAllGatesPassed,
    benchSplits: parsedSplits,
  };
}

export function parseWorkstationOverview(value: unknown): WorkstationOverview {
  if (!isRecord(value) || value.schemaVersion !== 1 || value.fixtureOnly !== true) {
    throw new Error("Unsupported workstation overview");
  }
  const { documents, evidence, deepReview, analysis, packsAndValidity, privacyAndDiagnostics } =
    value;
  if (
    !isRecord(documents) ||
    !isRecord(evidence) ||
    !isRecord(deepReview) ||
    !isRecord(analysis) ||
    !isRecord(packsAndValidity) ||
    !isRecord(privacyAndDiagnostics)
  ) {
    throw new Error("Malformed workstation overview sections");
  }

  if (
    !isNonEmptyString(evidence.corpusDescription) ||
    !isCount(evidence.totalDocuments) ||
    !isCount(evidence.activeIndependentStudies) ||
    !Array.isArray(evidence.sources) ||
    evidence.sources.length !== evidence.totalDocuments
  ) {
    throw new Error("Invalid evidence pane");
  }

  if (
    !isNonEmptyString(deepReview.protocolId) ||
    !isNonEmptyString(deepReview.protocolTitle) ||
    !isCount(deepReview.protocolVersion) ||
    deepReview.protocolVersion === 0 ||
    !isNonEmptyString(deepReview.protocolDigestPrefix) ||
    !isCount(deepReview.auditEventCount) ||
    !isNonEmptyString(deepReview.auditBundleDigestPrefix) ||
    !isCount(deepReview.spanAuditSpanCount) ||
    deepReview.spanAuditSpanCount === 0 ||
    !isCount(deepReview.spanAuditOverlapCount) ||
    !isNonEmptyString(deepReview.spanAuditFingerprintPrefix) ||
    !isCount(deepReview.offsetProjectionFormatsVerified) ||
    deepReview.offsetProjectionFormatsVerified === 0 ||
    !Array.isArray(deepReview.extractions) ||
    !isNonEmptyString(deepReview.certaintyOutcome) ||
    typeof deepReview.certaintyLevel !== "string" ||
    !Object.hasOwn(CERTAINTY_LEVELS, deepReview.certaintyLevel) ||
    (deepReview.certaintyStatus !== "PROPOSED" && deepReview.certaintyStatus !== "CONFIRMED") ||
    !Array.isArray(deepReview.certaintyReasons) ||
    deepReview.certaintyReasons.length !== 8 ||
    !deepReview.certaintyReasons.every(isNonEmptyString) ||
    !isNonEmptyString(deepReview.externalWorkerGate)
  ) {
    throw new Error("Invalid deep review pane");
  }

  if (
    !isCount(packsAndValidity.validityEpoch) ||
    packsAndValidity.validityEpoch === 0 ||
    !isNonEmptyString(packsAndValidity.rightsGrantVersion) ||
    !isNonEmptyString(packsAndValidity.packId) ||
    !isNonEmptyString(packsAndValidity.packDigestPrefix) ||
    !Array.isArray(packsAndValidity.admissiblePackDocIds) ||
    !packsAndValidity.admissiblePackDocIds.every(isNonEmptyString) ||
    !Array.isArray(packsAndValidity.excludedFromPack) ||
    packsAndValidity.signedPackStoreVerified !== true ||
    packsAndValidity.antiRollbackVerified !== true ||
    !isNonEmptyString(packsAndValidity.signedPackTrustRoot) ||
    !isNonEmptyString(packsAndValidity.signedPackGate)
  ) {
    throw new Error("Invalid packs pane");
  }

  if (
    privacyAndDiagnostics.networkPosture !== "NETWORK_LOCKED" ||
    privacyAndDiagnostics.coreHttpClientsPresent !== false ||
    !isNonEmptyString(privacyAndDiagnostics.vaultDomainVersion) ||
    !isNonEmptyString(privacyAndDiagnostics.schemaDigestPrefix) ||
    typeof privacyAndDiagnostics.storeEstablished !== "boolean" ||
    typeof privacyAndDiagnostics.recordSemanticsDoctorPassed !== "boolean" ||
    privacyAndDiagnostics.hostileMimeQuarantineActive !== true ||
    typeof privacyAndDiagnostics.recoveryEnvelopeEnrolled !== "boolean" ||
    privacyAndDiagnostics.privateDataReady !== false ||
    !Array.isArray(privacyAndDiagnostics.openResidualRiskClasses) ||
    privacyAndDiagnostics.openResidualRiskClasses.length === 0 ||
    !privacyAndDiagnostics.openResidualRiskClasses.every(isNonEmptyString) ||
    privacyAndDiagnostics.webviewIncognitoDefault !== true ||
    privacyAndDiagnostics.outboundSurveillanceDefaultOptIn !== false ||
    privacyAndDiagnostics.clinicalUseAuthorized !== false ||
    privacyAndDiagnostics.brokerLockedDenialVerified !== true ||
    privacyAndDiagnostics.egressPreviewReceiptVerified !== true ||
    !isNonEmptyString(privacyAndDiagnostics.osSandboxTarget) ||
    !isNonEmptyString(privacyAndDiagnostics.osSandboxQualification) ||
    privacyAndDiagnostics.completedEngineering !== true ||
    privacyAndDiagnostics.independentlyVerifiedEngineering !== true ||
    privacyAndDiagnostics.aiAssistedSecurityQualification !== true ||
    privacyAndDiagnostics.automatedScientificEvaluation !== true ||
    privacyAndDiagnostics.researchReleaseQualification !== true ||
    privacyAndDiagnostics.actualClinicalValidation !== false ||
    privacyAndDiagnostics.actualRegulatoryAuthorization !== false ||
    privacyAndDiagnostics.humanIndependentSecurityReview !== false ||
    privacyAndDiagnostics.osCaCodeSigned !== false
  ) {
    throw new Error("Invalid privacy pane");
  }

  return {
    schemaVersion: 1,
    fixtureOnly: true,
    documents: parseDocumentsPane(documents),
    evidence: {
      corpusDescription: evidence.corpusDescription,
      totalDocuments: evidence.totalDocuments,
      activeIndependentStudies: evidence.activeIndependentStudies,
      sources: evidence.sources.map(parseSourceRecord),
      guidelinesAndFhir: parseGuidelinesAndFhir(evidence.guidelinesAndFhir),
    },
    deepReview: {
      protocolId: deepReview.protocolId,
      protocolTitle: deepReview.protocolTitle,
      protocolVersion: deepReview.protocolVersion,
      protocolDigestPrefix: deepReview.protocolDigestPrefix,
      auditEventCount: deepReview.auditEventCount,
      auditBundleDigestPrefix: deepReview.auditBundleDigestPrefix,
      spanAuditSpanCount: deepReview.spanAuditSpanCount,
      spanAuditOverlapCount: deepReview.spanAuditOverlapCount,
      spanAuditFingerprintPrefix: deepReview.spanAuditFingerprintPrefix,
      offsetProjectionFormatsVerified: deepReview.offsetProjectionFormatsVerified,
      extractions: deepReview.extractions.map(parseExtractionRow),
      certaintyOutcome: deepReview.certaintyOutcome,
      certaintyLevel: deepReview.certaintyLevel as CertaintyKey,
      certaintyStatus: deepReview.certaintyStatus,
      certaintyReasons: deepReview.certaintyReasons,
      systematicReview: parseSystematicReview(deepReview.systematicReview),
      externalWorkerGate: deepReview.externalWorkerGate,
    },
    analysis: parseAnalysisPane(analysis),
    packsAndValidity: {
      validityEpoch: packsAndValidity.validityEpoch,
      rightsGrantVersion: packsAndValidity.rightsGrantVersion,
      packId: packsAndValidity.packId,
      packDigestPrefix: packsAndValidity.packDigestPrefix,
      admissiblePackDocIds: packsAndValidity.admissiblePackDocIds,
      excludedFromPack: packsAndValidity.excludedFromPack.map(parseExcluded),
      signedPackStoreVerified: true,
      antiRollbackVerified: true,
      signedPackTrustRoot: packsAndValidity.signedPackTrustRoot,
      signedPackGate: packsAndValidity.signedPackGate,
    },
    privacyAndDiagnostics: {
      networkPosture: "NETWORK_LOCKED",
      coreHttpClientsPresent: false,
      vaultDomainVersion: privacyAndDiagnostics.vaultDomainVersion,
      schemaDigestPrefix: privacyAndDiagnostics.schemaDigestPrefix,
      storeEstablished: privacyAndDiagnostics.storeEstablished,
      recordSemanticsDoctorPassed: privacyAndDiagnostics.recordSemanticsDoctorPassed,
      hostileMimeQuarantineActive: true,
      recoveryEnvelopeEnrolled: privacyAndDiagnostics.recoveryEnvelopeEnrolled,
      privateDataReady: false,
      openResidualRiskClasses: privacyAndDiagnostics.openResidualRiskClasses,
      webviewIncognitoDefault: true,
      outboundSurveillanceDefaultOptIn: false,
      clinicalUseAuthorized: false,
      brokerLockedDenialVerified: true,
      egressPreviewReceiptVerified: true,
      osSandboxTarget: privacyAndDiagnostics.osSandboxTarget,
      osSandboxQualification: privacyAndDiagnostics.osSandboxQualification,
      completedEngineering: true,
      independentlyVerifiedEngineering: true,
      aiAssistedSecurityQualification: true,
      automatedScientificEvaluation: true,
      researchReleaseQualification: true,
      actualClinicalValidation: false,
      actualRegulatoryAuthorization: false,
      humanIndependentSecurityReview: false,
      osCaCodeSigned: false,
    },
  };
}
