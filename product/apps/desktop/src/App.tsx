import { invoke } from "@tauri-apps/api/core";
import { type FormEvent, type KeyboardEvent, useEffect, useRef, useState } from "react";
import { type AskView, type Citation, FUNNEL_STAGES, parseAskView, spanSegments } from "./ask-view";
import {
  type Locale,
  type UiCatalogue,
  type WorkstationTab,
  UI_TEXT,
  WORKSTATION_TABS,
  directionForLocale,
  nextTabForKey,
} from "./i18n";
import {
  type BilingualAskView,
  type WorkstationOverview,
  parseBilingualAskView,
  parseWorkstationOverview,
} from "./workstation-types";
import { RequestLane, runLatest } from "./request-lane";

type Lanes = { ask: RequestLane; bilingual: RequestLane; confirm: RequestLane };

function createLanes(
  onAsk: (pending: boolean) => void,
  onBilingual: (pending: boolean) => void,
  onConfirm: (pending: boolean) => void,
): Lanes {
  return { ask: new RequestLane(onAsk), bilingual: new RequestLane(onBilingual), confirm: new RequestLane(onConfirm) };
}

const EXAMPLE = "Does veltrixamine help adults with glimmer syndrome?";
const BILINGUAL_EXAMPLE =
  "\u0647\u0644 \u064A\u0633\u0627\u0639\u062F \u0641\u0644\u062A\u0631\u064A\u0643\u0633\u0627\u0645\u064A\u0646 \u0627\u0644\u0628\u0627\u0644\u063A\u064A\u0646 \u0645\u0639 \u0645\u062A\u0644\u0627\u0632\u0645\u0629 \u0627\u0644\u0648\u0645\u064A\u0636\u061F";
const FIXTURE_NOTICE = "Invented engineering fixture. Not medical information.";

function FunnelTrace({ view, text }: { view: AskView; text: UiCatalogue }) {
  return (
    <section aria-labelledby="trace-heading">
      <h2 id="trace-heading">{text.traceHeading}</h2>
      <ol className="funnel">
        {FUNNEL_STAGES.map(([stage]) => (
          <li key={stage}>
            <span className="count">{view.funnel[stage]}</span> {text.funnelLabels[stage]}
          </li>
        ))}
      </ol>
      {view.excluded.length > 0 && (
        <>
          <h3>{text.excludedHeading}</h3>
          <ul>
            {view.excluded.map((item) => (
              <li key={item.docId}>
                <code dir="ltr">{item.docId}</code> (<code dir="ltr">{item.reasonCode}</code>): {item.reason}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

function SourcePanel({
  citation,
  text,
  headingId = "source-heading",
}: {
  citation: Citation;
  text: UiCatalogue;
  headingId?: string;
}) {
  const mark = useRef<HTMLElement>(null);
  useEffect(() => {
    mark.current?.focus();
    mark.current?.scrollIntoView({ block: "center" });
  }, [citation]);
  const [before, span, after] = spanSegments(citation.sourceText, citation.startScalar, citation.endScalar);
  return (
    <section aria-labelledby={headingId}>
      <h2 id={headingId}>
        {text.sourceHeadingPrefix}
        <code dir="ltr">{citation.sourceId}</code>
        {text.versionPrefix}
        <code dir="ltr">{citation.sourceVersion}</code>
      </h2>
      <p dir="auto" className="source">
        {before}
        <mark ref={mark} tabIndex={-1}>{span}</mark>
        {after}
      </p>
    </section>
  );
}

function DocumentsSection({ overview, text }: { overview: WorkstationOverview; text: UiCatalogue }) {
  const { documents } = overview;
  const yn = (flag: boolean) => (flag ? text.yesValue : text.noValue);
  return (
    <section aria-labelledby="documents-heading">
      <h2 id="documents-heading">{text.documentsHeading}</h2>
      <h3>{text.pdfReaderHeading}</h3>
      <dl className="kv-grid">
        <div>
          <dt>{text.pdfDocIdLabel}</dt>
          <dd>
            <code dir="ltr">{documents.pdfDocumentId}</code> (<code dir="ltr">{documents.pdfDigestPrefix}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.pdfPagesLabel}</dt>
          <dd className="count">{documents.pageCount}</dd>
        </div>
        <div>
          <dt>{text.pdfActiveContentBlockedLabel}</dt>
          <dd>{yn(documents.activeContentQuarantined)}</dd>
        </div>
        <div>
          <dt>{text.pdfScannedAbstainLabel}</dt>
          <dd>{yn(documents.scannedPageAbstained)}</dd>
        </div>
      </dl>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{text.colPageNum}</th>
              <th scope="col">{text.colSpan}</th>
              <th scope="col">{text.colExcerpt}</th>
            </tr>
          </thead>
          <tbody>
            {documents.pages.map((page) => (
              <tr key={page.pageNumber}>
                <td className="count">{page.pageNumber}</td>
                <td>
                  <code dir="ltr">
                    {page.startScalar}..{page.endScalar}
                  </code>
                </td>
                <td dir="auto">{page.excerpt}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h3>{text.safeOcrHeading}</h3>
      <p className="gate-note" role="note">
        {text.safeOcrPolicyLabel}: <code dir="ltr">{documents.safeOcrPolicyVersion}</code>
      </p>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{text.colField}</th>
              <th scope="col">{text.colRawValue}</th>
              <th scope="col">{text.colUnit}</th>
              <th scope="col">{text.colDecision}</th>
              <th scope="col">{text.colRationale}</th>
            </tr>
          </thead>
          <tbody>
            {documents.safeOcrChecks.map((check) => (
              <tr key={check.fieldLabel}>
                <td>{check.fieldLabel}</td>
                <td>
                  <code dir="ltr">{check.rawValue}</code>
                </td>
                <td>
                  <code dir="ltr">{check.unitCode}</code>
                </td>
                <td>
                  <code
                    dir="ltr"
                    className={check.decisionState === "VERIFIED_AUTO" ? "tag-ok" : "tag-warn"}
                  >
                    {check.decisionState}
                  </code>
                </td>
                <td>{check.rationale}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function EvidenceSection({ overview, text }: { overview: WorkstationOverview; text: UiCatalogue }) {
  const { evidence } = overview;
  const gf = evidence.guidelinesAndFhir;
  return (
    <section aria-labelledby="evidence-heading">
      <h2 id="evidence-heading">{text.evidenceHeading}</h2>
      <dl className="kv-grid">
        <div>
          <dt>{text.totalDocsLabel}</dt>
          <dd className="count">{evidence.totalDocuments}</dd>
        </div>
        <div>
          <dt>{text.independentStudiesLabel}</dt>
          <dd className="count">{evidence.activeIndependentStudies}</dd>
        </div>
      </dl>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{text.colDocId}</th>
              <th scope="col">{text.colStudyId}</th>
              <th scope="col">{text.colPopulation}</th>
              <th scope="col">{text.colStanding}</th>
              <th scope="col">{text.colRights}</th>
              <th scope="col">{text.colDigest}</th>
            </tr>
          </thead>
          <tbody>
            {evidence.sources.map((src) => (
              <tr key={src.docId}>
                <td><code dir="ltr">{src.docId}</code></td>
                <td><code dir="ltr">{src.studyId}</code></td>
                <td>{src.population}</td>
                <td>
                  <code dir="ltr" className={src.citable ? "tag-ok" : "tag-warn"}>
                    {src.publicationState}
                  </code>
                </td>
                <td>
                  <code dir="ltr" className={src.rightsAdmissible ? "tag-ok" : "tag-warn"}>
                    {src.rights}
                  </code>
                </td>
                <td><code dir="ltr">{src.sourceDigestPrefix}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h3>{text.guidelinesHeading}</h3>
      <dl className="kv-grid">
        <div>
          <dt>{text.activeGuidelinesLabel}</dt>
          <dd>
            <code dir="ltr">{gf.activeGuidelineIds.join(", ")}</code>
          </dd>
        </div>
        <div>
          <dt>{text.supersededGuidelinesLabel}</dt>
          <dd>
            <code dir="ltr">{gf.supersededGuidelineIds.join(", ")}</code>
          </dd>
        </div>
        <div>
          <dt>{text.issuerConflictsLabel}</dt>
          <dd>
            <span className="count">{gf.issuerConflictCount}</span> (
            <code dir="ltr">{gf.contradictionState}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.snapshotReproductionLabel}</dt>
          <dd>
            <code dir="ltr">{gf.snapshotId}</code> (<code dir="ltr">{gf.snapshotDigestPrefix}</code>):{" "}
            <code dir="ltr">{gf.snapshotActiveState}</code> /{" "}
            <code dir="ltr">{gf.snapshotRevokedState}</code>
          </dd>
        </div>
        <div>
          <dt>{text.fhirResearchGateLabel}</dt>
          <dd>
            <code dir="ltr">FHIR {gf.fhirVersion}</code> &mdash;{" "}
            <span className="count">{gf.fhirResourcesVerified}</span> (
            {gf.fhirLivePatientBlocked ? text.yesValue : text.noValue})
          </dd>
        </div>
        <div>
          <dt>{text.ucumSubsetLabel}</dt>
          <dd className="count">{gf.ucumAdmittedCount}</dd>
        </div>
      </dl>
    </section>
  );
}

function DeepReviewSection({
  overview,
  text,
  onConfirmReviewItem,
  confirmBusy,
}: {
  overview: WorkstationOverview;
  text: UiCatalogue;
  onConfirmReviewItem?: (itemId: string) => void;
  confirmBusy?: boolean;
}) {
  const { deepReview } = overview;
  const sr = deepReview.systematicReview;
  return (
    <section aria-labelledby="review-heading">
      <h2 id="review-heading">{text.reviewHeading}</h2>
      <h3>{text.protocolHeading}</h3>
      <p>{deepReview.protocolTitle}</p>
      <dl className="kv-grid">
        <div>
          <dt>{text.protocolVersionLabel}</dt>
          <dd>
            <code dir="ltr">{deepReview.protocolId}</code> v{deepReview.protocolVersion} (
            <code dir="ltr">{deepReview.protocolDigestPrefix}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.auditEventsLabel}</dt>
          <dd>
            <span className="count">{deepReview.auditEventCount}</span> (
            <code dir="ltr">{deepReview.auditBundleDigestPrefix}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.spanAuditLabel}</dt>
          <dd>
            <span className="count">{deepReview.spanAuditSpanCount}</span> /{" "}
            <span className="count">{deepReview.spanAuditOverlapCount}</span> (
            <code dir="ltr">{deepReview.spanAuditFingerprintPrefix}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.offsetProjectionLabel}</dt>
          <dd className="count">{deepReview.offsetProjectionFormatsVerified}</dd>
        </div>
      </dl>

      <h3>{text.prismaFlowHeading}</h3>
      <dl className="kv-grid">
        <div>
          <dt>{text.prismaIdentifiedLabel}</dt>
          <dd className="count">{sr.identifiedCount}</dd>
        </div>
        <div>
          <dt>{text.prismaDeduplicatedLabel}</dt>
          <dd className="count">{sr.deduplicatedCount}</dd>
        </div>
        <div>
          <dt>{text.prismaScreenedLabel}</dt>
          <dd>
            <span className="count">{sr.screenedCount}</span> (
            <span className="count">{sr.includedCount}</span> /{" "}
            <span className="count">{sr.excludedCount}</span>,{" "}
            <code dir="ltr">{sr.reviewLogDigestPrefix}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.prismaUncertainPairsLabel}</dt>
          <dd className="count">{sr.uncertainPairCount}</dd>
        </div>
        <div>
          <dt>{text.activeScreeningWssLabel}</dt>
          <dd>
            <code dir="ltr">{sr.activeScreeningWss}</code>
          </dd>
        </div>
        <div>
          <dt>{text.activeScreeningNdcgLabel}</dt>
          <dd>
            <code dir="ltr">{sr.activeScreeningNdcg}</code>
          </dd>
        </div>
      </dl>

      <h3>{text.extractionsHeading}</h3>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{text.colDocId}</th>
              <th scope="col">{text.colOutcome}</th>
              <th scope="col">{text.colEstimate}</th>
              <th scope="col">{text.colSpan}</th>
              <th scope="col">{text.colState}</th>
              <th scope="col">{text.colQuote}</th>
              <th scope="col">{text.colAction}</th>
            </tr>
          </thead>
          <tbody>
            {deepReview.extractions.map((row) => (
              <tr key={row.extractionId}>
                <td><code dir="ltr">{row.sourceId}</code></td>
                <td>{row.outcomeLabel}</td>
                <td>{row.pointEstimateText} ({row.timepoint})</td>
                <td><code dir="ltr">{row.startScalar}..{row.endScalar}</code></td>
                <td>
                  <code dir="ltr" className={row.workflowState === "CONFIRMED" ? "tag-ok" : "tag-warn"}>
                    {row.workflowState}
                  </code>{" "}
                  (<code dir="ltr">{row.actorLabel}</code>)
                </td>
                <td dir="auto">{row.quoteText}</td>
                <td>
                  {row.workflowState === "PROPOSED" ? (
                    <button
                      id={`confirm-${row.extractionId}`}
                      type="button"
                      disabled={Boolean(confirmBusy)}
                      onClick={() => onConfirmReviewItem?.(row.extractionId)}
                    >
                      {text.confirmExtractionButton}
                    </button>
                  ) : (
                    <span>{text.confirmedBadge}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h3>{text.appraisalHeading}</h3>
      <p>
        <strong>{deepReview.certaintyOutcome}</strong> &mdash; {text.certaintyLabel}:{" "}
        <strong>{text.certaintyLevels[deepReview.certaintyLevel]}</strong> (
        <code dir="ltr">{deepReview.certaintyStatus}</code>)
      </p>
      {deepReview.certaintyStatus === "PROPOSED" && (
        <p>
          <button
            id="confirm-grade-glimmer"
            type="button"
            disabled={Boolean(confirmBusy)}
            onClick={() => onConfirmReviewItem?.("grade-glimmer-adults-v1")}
          >
            {text.confirmGradeButton}
          </button>
        </p>
      )}
      <ul>
        {deepReview.certaintyReasons.map((reason) => (
          <li key={reason}>{reason}</li>
        ))}
      </ul>
      <p className="gate-note" role="note">{deepReview.externalWorkerGate}</p>
    </section>
  );
}

function AnalysisSection({ overview, text }: { overview: WorkstationOverview; text: UiCatalogue }) {
  const { analysis } = overview;
  const yn = (flag: boolean) => (flag ? text.yesValue : text.noValue);
  return (
    <section aria-labelledby="analysis-heading">
      <h2 id="analysis-heading">{text.analysisHeading}</h2>
      <h3>{text.metaPoolingHeading}</h3>
      <dl className="kv-grid">
        <div>
          <dt>{text.estimatorLabel}</dt>
          <dd>
            <code dir="ltr">{analysis.estimatorLabel}</code> (<span className="count">{analysis.independentStudyCount}</span>)
          </dd>
        </div>
        <div>
          <dt>{text.pooledEffectLabel}</dt>
          <dd>
            <code dir="ltr">{analysis.pooledEffectRe}</code> (&tau;2=<code dir="ltr">{analysis.tauSquared}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.hksjIntervalLabel}</dt>
          <dd>
            <code dir="ltr">
              [{analysis.hksjIntervalLo}, {analysis.hksjIntervalHi}]
            </code>
          </dd>
        </div>
        <div>
          <dt>{text.predictionIntervalLabel}</dt>
          <dd>
            <code dir="ltr">
              [{analysis.predictionIntervalLo}, {analysis.predictionIntervalHi}]
            </code>
          </dd>
        </div>
        <div>
          <dt>{text.heterogeneityI2Label}</dt>
          <dd>
            <code dir="ltr">{analysis.heterogeneityRatioI2}</code>
          </dd>
        </div>
        <div>
          <dt>{text.cochranQLabel}</dt>
          <dd>
            <code dir="ltr">{analysis.cochranQ}</code>
          </dd>
        </div>
        <div>
          <dt>{text.duplicateStudyRefusedLabel}</dt>
          <dd>{yn(analysis.duplicateStudyRefused)}</dd>
        </div>
      </dl>

      <h3>{text.benchHeading}</h3>
      <dl className="kv-grid">
        <div>
          <dt>{text.benchDigestLabel}</dt>
          <dd>
            <code dir="ltr">{analysis.benchPacketDigestPrefix}</code> (
            <span className="count">{analysis.benchSplitCount}</span>)
          </dd>
        </div>
        <div>
          <dt>{text.benchSplitsPassedLabel}</dt>
          <dd>{yn(analysis.benchAllGatesPassed)}</dd>
        </div>
      </dl>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{text.colSplitId}</th>
              <th scope="col">{text.colAcceptance}</th>
              <th scope="col">{text.colLangSlice}</th>
              <th scope="col">{text.colMetricKey}</th>
              <th scope="col">{text.colMetricValue}</th>
            </tr>
          </thead>
          <tbody>
            {analysis.benchSplits.map((split) => (
              <tr key={split.splitId}>
                <td>
                  <code dir="ltr">{split.splitId}</code>
                </td>
                <td>
                  <code dir="ltr" className={split.gatePassed ? "tag-ok" : "tag-warn"}>
                    {split.acceptanceRow}
                  </code>
                </td>
                <td>
                  <code dir="ltr">{split.languageSlice}</code>
                </td>
                <td>
                  <code dir="ltr">{split.primaryMetricKey}</code>
                </td>
                <td>
                  <code dir="ltr">{split.primaryMetricValue}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function PrivacyAndPacksSection({
  overview,
  text,
}: {
  overview: WorkstationOverview;
  text: UiCatalogue;
}) {
  const { packsAndValidity, privacyAndDiagnostics: p } = overview;
  const yn = (flag: boolean) => (flag ? text.yesValue : text.noValue);
  return (
    <section aria-labelledby="privacy-heading">
      <h2 id="privacy-heading">{text.privacyHeading}</h2>
      <dl className="kv-grid">
        <div>
          <dt>{text.networkPostureLabel}</dt>
          <dd><code dir="ltr">{p.networkPosture}</code></dd>
        </div>
        <div>
          <dt>{text.httpClientsLabel}</dt>
          <dd>{yn(p.coreHttpClientsPresent)}</dd>
        </div>
        <div>
          <dt>{text.brokerLockedDenialLabel}</dt>
          <dd>{yn(p.brokerLockedDenialVerified)}</dd>
        </div>
        <div>
          <dt>{text.egressPreviewReceiptLabel}</dt>
          <dd>{yn(p.egressPreviewReceiptVerified)}</dd>
        </div>
        <div>
          <dt>{text.osSandboxLabel}</dt>
          <dd>
            <code dir="ltr">{p.osSandboxTarget}</code> (<code dir="ltr">{p.osSandboxQualification}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.vaultDomainLabel}</dt>
          <dd><code dir="ltr">{p.vaultDomainVersion}</code></dd>
        </div>
        <div>
          <dt>{text.schemaDigestLabel}</dt>
          <dd><code dir="ltr">{p.schemaDigestPrefix}</code></dd>
        </div>
        <div>
          <dt>{text.storeEstablishedLabel}</dt>
          <dd>{yn(p.storeEstablished)}</dd>
        </div>
        <div>
          <dt>{text.recordDoctorLabel}</dt>
          <dd>{yn(p.recordSemanticsDoctorPassed)}</dd>
        </div>
        <div>
          <dt>{text.mimeQuarantineLabel}</dt>
          <dd>{yn(p.hostileMimeQuarantineActive)}</dd>
        </div>
        <div>
          <dt>{text.recoveryEnvelopeLabel}</dt>
          <dd>{yn(p.recoveryEnvelopeEnrolled)}</dd>
        </div>
        <div>
          <dt>{text.privateDataReadyLabel}</dt>
          <dd>{yn(p.privateDataReady)}</dd>
        </div>
        <div>
          <dt>{text.incognitoDefaultLabel}</dt>
          <dd>{yn(p.webviewIncognitoDefault)}</dd>
        </div>
        <div>
          <dt>{text.outboundOptInLabel}</dt>
          <dd>{yn(p.outboundSurveillanceDefaultOptIn)}</dd>
        </div>
        <div>
          <dt>{text.clinicalAuthorizedLabel}</dt>
          <dd>{yn(p.clinicalUseAuthorized)}</dd>
        </div>
      </dl>

      <h3 id="packs-heading">{text.packsHeading}</h3>
      <dl className="kv-grid">
        <div>
          <dt>{text.validityEpochLabel}</dt>
          <dd className="count">{packsAndValidity.validityEpoch}</dd>
        </div>
        <div>
          <dt>{text.rightsGrantLabel}</dt>
          <dd><code dir="ltr">{packsAndValidity.rightsGrantVersion}</code></dd>
        </div>
        <div>
          <dt>{text.packIdLabel}</dt>
          <dd>
            <code dir="ltr">{packsAndValidity.packId}</code> (
            <code dir="ltr">{packsAndValidity.packDigestPrefix}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.signedPackVerifiedLabel}</dt>
          <dd>
            {yn(packsAndValidity.signedPackStoreVerified)} (
            <code dir="ltr">{packsAndValidity.signedPackTrustRoot}</code>)
          </dd>
        </div>
        <div>
          <dt>{text.antiRollbackVerifiedLabel}</dt>
          <dd>{yn(packsAndValidity.antiRollbackVerified)}</dd>
        </div>
      </dl>

      <h3>{text.admissibleDocsHeading}</h3>
      <ul>
        {packsAndValidity.admissiblePackDocIds.map((docId) => (
          <li key={docId}><code dir="ltr">{docId}</code></li>
        ))}
      </ul>

      <h3>{text.excludedPackHeading}</h3>
      <ul>
        {packsAndValidity.excludedFromPack.map((item) => (
          <li key={item.docId}>
            <code dir="ltr">{item.docId}</code> (<code dir="ltr">{item.reasonCode}</code>): {item.reason}
          </li>
        ))}
      </ul>
      <p className="gate-note" role="note">{packsAndValidity.signedPackGate}</p>

      <h3>{text.qualificationAxesHeading}</h3>
      <dl className="kv-grid">
        <div>
          <dt>{text.completedEngineeringAxisLabel}</dt>
          <dd>{yn(p.completedEngineering)}</dd>
        </div>
        <div>
          <dt>{text.independentlyVerifiedAxisLabel}</dt>
          <dd>{yn(p.independentlyVerifiedEngineering)}</dd>
        </div>
        <div>
          <dt>{text.aiSecurityAxisLabel}</dt>
          <dd>{yn(p.aiAssistedSecurityQualification)}</dd>
        </div>
        <div>
          <dt>{text.automatedEvalAxisLabel}</dt>
          <dd>{yn(p.automatedScientificEvaluation)}</dd>
        </div>
        <div>
          <dt>{text.researchReleaseAxisLabel}</dt>
          <dd>{yn(p.researchReleaseQualification)}</dd>
        </div>
        <div>
          <dt>{text.clinicalValidationAxisLabel}</dt>
          <dd>{yn(p.actualClinicalValidation)}</dd>
        </div>
        <div>
          <dt>{text.regulatoryAxisLabel}</dt>
          <dd>{yn(p.actualRegulatoryAuthorization)}</dd>
        </div>
        <div>
          <dt>{text.humanSecurityAxisLabel}</dt>
          <dd>{yn(p.humanIndependentSecurityReview)}</dd>
        </div>
        <div>
          <dt>{text.osCodeSignedAxisLabel}</dt>
          <dd>{yn(p.osCaCodeSigned)}</dd>
        </div>
      </dl>

      <h3>{text.residualRiskHeading}</h3>
      <ul>
        {p.openResidualRiskClasses.map((riskClass) => (
          <li key={riskClass}><code dir="ltr">{riskClass}</code></li>
        ))}
      </ul>
    </section>
  );
}

export type WorkstationShellProps = {
  locale: Locale;
  activeTab: WorkstationTab;
  question: string;
  view: AskView | null;
  selected: Citation | null;
  failure: string | null;
  busy: boolean;
  asked: string;
  bilingualQuery?: string;
  bilingualView?: BilingualAskView | null;
  bilingualSelected?: Citation | null;
  bilingualBusy?: boolean;
  overview: WorkstationOverview | null;
  overviewError: string | null;
  overviewPending?: boolean;
  confirmBusy?: boolean;
  onToggleLocale?: () => void;
  onSelectTab?: (tab: WorkstationTab) => void;
  onTabKeyDown?: (event: KeyboardEvent<HTMLButtonElement>, current: WorkstationTab) => void;
  onTabRef?: (tab: WorkstationTab, el: HTMLButtonElement | null) => void;
  onQuestionChange?: (value: string) => void;
  onSubmit?: (event: FormEvent) => void;
  onSelectCitation?: (citation: Citation) => void;
  onBilingualQueryChange?: (value: string) => void;
  onBilingualSubmit?: () => void;
  onSelectBilingualCitation?: (citation: Citation) => void;
  onConfirmReviewItem?: (itemId: string) => void;
};

export function WorkstationShell({
  locale,
  activeTab,
  question,
  view,
  selected,
  failure,
  busy,
  asked,
  bilingualQuery = BILINGUAL_EXAMPLE,
  bilingualView = null,
  bilingualSelected = null,
  bilingualBusy = false,
  overview,
  overviewError,
  overviewPending = false,
  confirmBusy = false,
  onToggleLocale,
  onSelectTab,
  onTabKeyDown,
  onTabRef,
  onQuestionChange,
  onSubmit,
  onSelectCitation,
  onBilingualQueryChange,
  onBilingualSubmit,
  onSelectBilingualCitation,
  onConfirmReviewItem,
}: WorkstationShellProps) {
  const dir = directionForLocale(locale);
  const text = UI_TEXT[locale];

  return (
    <div className="workstation-shell" lang={locale} dir={dir}>
      <a className="skip-link" href="#main-content">{text.skipToMain}</a>
      <header className="topbar">
        <div className="topbar-row">
          <h1>{activeTab === "ask" ? text.askHeading : text.workstationHeading}</h1>
          <button
            id="locale-toggle"
            type="button"
            className="locale-button"
            onClick={onToggleLocale}
          >
            {text.switchLocaleButton}
          </button>
        </div>
        <nav aria-label={text.sectionsNavLabel}>
          <div role="tablist" aria-label={text.sectionsNavLabel} className="tablist">
            {WORKSTATION_TABS.map((tab) => (
              <button
                key={tab}
                ref={(el) => {
                  onTabRef?.(tab, el);
                }}
                id={`tab-${tab}`}
                role="tab"
                type="button"
                className="tab-button"
                aria-selected={activeTab === tab}
                aria-controls={`panel-${tab}`}
                tabIndex={activeTab === tab ? 0 : -1}
                onClick={() => onSelectTab?.(tab)}
                onKeyDown={(event) => onTabKeyDown?.(event, tab)}
              >
                {text.tabs[tab]}
              </button>
            ))}
          </div>
        </nav>
      </header>

      <main id="main-content">
        <p className="notice" role="note">{locale === "en" ? FIXTURE_NOTICE : text.fixtureNotice}</p>

        <div
          id={`panel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`tab-${activeTab}`}
          aria-busy={overviewPending}
        >
          {activeTab === "ask" && (
            <>
              <form onSubmit={onSubmit}>
                <label htmlFor="question">{text.questionLabel}</label>
                <textarea
                  id="question"
                  dir="auto"
                  rows={2}
                  maxLength={1024}
                  value={question}
                  readOnly={busy}
                  onChange={(event) => onQuestionChange?.(event.target.value)}
                />
                <button type="submit" disabled={busy}>{busy ? text.checkingButton : text.askButton}</button>
              </form>

              <div aria-live="polite">
                {failure && <p className="failure" role="alert">{text.failurePrefix}{failure}</p>}
                {view && (
                  <section aria-labelledby="outcome-heading">
                    <p className="asked">{text.askedLabel}<span dir="auto">{asked}</span></p>
                    <h2 id="outcome-heading" className={`outcome ${view.brief ? "answered" : "refused"}`}>
                      {text.outcomes[view.outcome]}
                    </h2>
                    {text.reasons[view.reason] && <p>{text.reasons[view.reason]}</p>}
                    {view.brief && <p dir="auto" className="brief">{view.brief}</p>}
                    {view.proofId && (
                      <p className="proof">
                        {view.alreadyCommitted ? text.alreadyCommitted : text.justCommitted}{" "}
                        <code dir="ltr">{view.proofId}</code>
                      </p>
                    )}
                  </section>
                )}
              </div>

              {view && view.citations.length > 0 && (
                <section aria-labelledby="citations-heading">
                  <h2 id="citations-heading">{text.citationsHeading}</h2>
                  <ul className="citations">
                    {view.citations.map((citation) => (
                      <li key={`${citation.claimId}-${citation.startScalar}`}>
                        <button type="button" onClick={() => onSelectCitation?.(citation)}>
                          {text.showCitedSpanPrefix}<span dir="ltr">{citation.sourceId}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
              {selected && <SourcePanel citation={selected} text={text} />}
              {view && <FunnelTrace view={view} text={text} />}

              <section aria-labelledby="bilingual-heading">
                <h2 id="bilingual-heading">{text.bilingualSectionHeading}</h2>
                <label htmlFor="bilingual-query">{text.bilingualQueryLabel}</label>
                <textarea
                  id="bilingual-query"
                  dir="auto"
                  rows={2}
                  maxLength={1024}
                  value={bilingualQuery}
                  readOnly={bilingualBusy}
                  onChange={(event) => onBilingualQueryChange?.(event.target.value)}
                />
                <button
                  id="bilingual-submit"
                  type="button"
                  disabled={bilingualBusy}
                  onClick={onBilingualSubmit}
                >
                  {bilingualBusy ? text.checkingButton : text.bilingualAskButton}
                </button>
                <div aria-live="polite">
                  {bilingualView && (
                    <div id="bilingual-result">
                      <dl className="kv-grid">
                        <div>
                          <dt>{text.bilingualDetectedLangLabel}</dt>
                          <dd><code dir="ltr">{bilingualView.detectedLanguage}</code></dd>
                        </div>
                        <div>
                          <dt>{text.bilingualHybridHitsLabel}</dt>
                          <dd className="count">{bilingualView.hybridRrfHitCount}</dd>
                        </div>
                        <div>
                          <dt>{text.bilingualNliVerifiedLabel}</dt>
                          <dd>{bilingualView.nliEntailmentVerified ? text.yesValue : text.noValue}</dd>
                        </div>
                      </dl>
                      <h3 id="bilingual-outcome-heading" className={`outcome ${bilingualView.brief ? "answered" : "refused"}`}>
                        {text.outcomes[bilingualView.outcome]}
                      </h3>
                      {text.reasons[bilingualView.reason] && <p>{text.reasons[bilingualView.reason]}</p>}
                      {bilingualView.brief && (
                        <p id="bilingual-brief" dir="auto" className="source">{bilingualView.brief}</p>
                      )}
                      {bilingualView.proofId && (
                        <p id="bilingual-proof" className="proof">
                          {bilingualView.alreadyCommitted ? text.alreadyCommitted : text.justCommitted}{" "}
                          <code dir="ltr">{bilingualView.proofId}</code>
                        </p>
                      )}
                      {bilingualView.citations.length > 0 && (
                        <ul id="bilingual-citations" className="bilingual-citations">
                          {bilingualView.citations.map((citation) => (
                            <li key={`${citation.claimId}-${citation.sourceId}-${citation.startScalar}`}>
                              <button
                                type="button"
                                onClick={() => onSelectBilingualCitation?.(citation)}
                              >
                                {text.showCitedSpanPrefix}<span dir="ltr">{citation.sourceId}</span>
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}
                      {bilingualSelected && (
                        <SourcePanel
                          citation={bilingualSelected}
                          text={text}
                          headingId="bilingual-source-heading"
                        />
                      )}
                    </div>
                  )}
                </div>
              </section>
            </>
          )}

          {activeTab !== "ask" && overviewError && (
            <p className="failure" role="alert">{text.failurePrefix}{overviewError}</p>
          )}
          {activeTab !== "ask" && !overview && !overviewError && (
            <p className="notice">{text.loadingOverview}</p>
          )}
          {activeTab === "documents" && overview && <DocumentsSection overview={overview} text={text} />}
          {activeTab === "evidence" && overview && <EvidenceSection overview={overview} text={text} />}
          {activeTab === "review" && overview && (
            <DeepReviewSection
              overview={overview}
              text={text}
              onConfirmReviewItem={onConfirmReviewItem}
              confirmBusy={confirmBusy}
            />
          )}
          {activeTab === "analysis" && overview && <AnalysisSection overview={overview} text={text} />}
          {activeTab === "privacy" && overview && <PrivacyAndPacksSection overview={overview} text={text} />}
        </div>
      </main>
    </div>
  );
}

export function App() {
  const [locale, setLocale] = useState<Locale>("en");
  const [activeTab, setActiveTab] = useState<WorkstationTab>("ask");
  const [question, setQuestion] = useState(EXAMPLE);
  const [view, setView] = useState<AskView | null>(null);
  const [selected, setSelected] = useState<Citation | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [asked, setAsked] = useState("");
  const [bilingualQuery, setBilingualQuery] = useState(BILINGUAL_EXAMPLE);
  const [bilingualView, setBilingualView] = useState<BilingualAskView | null>(null);
  const [bilingualSelected, setBilingualSelected] = useState<Citation | null>(null);
  const [bilingualBusy, setBilingualBusy] = useState(false);
  const [overview, setOverview] = useState<WorkstationOverview | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  // Counts overview requests still in flight, even ones whose result a tab change discarded.
  const [overviewPending, setOverviewPending] = useState(0);
  // Each tab change is a visit; the panel stays busy until that visit's effect has run.
  const [tabVisit, setTabVisit] = useState(0);
  const [fetchedVisit, setFetchedVisit] = useState(0);
  const [confirmBusy, setConfirmBusy] = useState(false);
  // One lane per request kind: each has its own pending flag, and only its newest request may
  // apply a result, so a late reply cannot overwrite a newer one or disable another button.
  const lanes = useRef<Lanes>(createLanes(setBusy, setBilingualBusy, setConfirmBusy));
  const tabRefs = useRef<Record<WorkstationTab, HTMLButtonElement | null>>({
    ask: null,
    documents: null,
    evidence: null,
    review: null,
    analysis: null,
    privacy: null,
  });

  const dir = directionForLocale(locale);

  useEffect(() => {
    document.documentElement.lang = locale;
    document.documentElement.dir = dir;
  }, [locale, dir]);

  // Each mount gets fresh lanes, and unmount drops every reply still in flight. StrictMode's
  // development remount therefore gets live lanes rather than the disposed ones.
  useEffect(() => {
    const mounted = createLanes(setBusy, setBilingualBusy, setConfirmBusy);
    lanes.current = mounted;
    return () => {
      mounted.ask.dispose();
      mounted.bilingual.dispose();
      mounted.confirm.dispose();
    };
  }, []);

  useEffect(() => {
    // Acknowledges this visit, so the panel is busy from the click's own render until here.
    setFetchedVisit(tabVisit);
    if (activeTab === "ask") return;
    let cancelled = false;
    setOverviewError(null);
    setOverviewPending((n) => n + 1);
    invoke("workstation_overview")
      .then((raw) => {
        if (!cancelled) setOverview(parseWorkstationOverview(raw));
      })
      .catch((error) => {
        if (!cancelled) {
          setOverview(null);
          setOverviewError(String(error));
        }
      })
      .finally(() => setOverviewPending((n) => n - 1));
    return () => {
      cancelled = true;
    };
  }, [activeTab, tabVisit]);

  function selectTab(next: WorkstationTab) {
    if (next === activeTab) return;
    setActiveTab(next);
    setTabVisit((v) => v + 1);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const { ask, bilingual } = lanes.current;
    // A new Ask clears the bilingual result, so a bilingual reply still in flight is dropped too.
    bilingual.invalidate();
    setAsked(question);
    setView(null);
    setSelected(null);
    setBilingualView(null);
    setBilingualSelected(null);
    setFailure(null);
    await runLatest(
      ask,
      async () => parseAskView(await invoke("ask_question", { question })),
      setView,
      (error) => setFailure(String(error)),
    );
  }

  async function submitBilingual() {
    setSelected(null);
    setBilingualView(null);
    setBilingualSelected(null);
    setFailure(null);
    await runLatest(
      lanes.current.bilingual,
      async () => parseBilingualAskView(await invoke("bilingual_research_ask", { query: bilingualQuery })),
      setBilingualView,
      (error) => setFailure(String(error)),
    );
  }

  async function confirmItem(itemId: string) {
    setOverviewError(null);
    await runLatest(
      lanes.current.confirm,
      async () => parseWorkstationOverview(await invoke("confirm_review_item", { itemId })),
      setOverview,
      (error) => setOverviewError(String(error)),
    );
  }

  function onTabKeyDown(event: KeyboardEvent<HTMLButtonElement>, current: WorkstationTab) {
    const next = nextTabForKey(current, event.key, dir);
    if (!next) return;
    event.preventDefault();
    selectTab(next);
    tabRefs.current[next]?.focus();
  }

  return (
    <WorkstationShell
      locale={locale}
      activeTab={activeTab}
      question={question}
      view={view}
      selected={selected}
      failure={failure}
      busy={busy}
      asked={asked}
      bilingualQuery={bilingualQuery}
      bilingualView={bilingualView}
      bilingualSelected={bilingualSelected}
      bilingualBusy={bilingualBusy}
      overview={overview}
      overviewError={overviewError}
      overviewPending={overviewPending > 0 || fetchedVisit !== tabVisit}
      confirmBusy={confirmBusy}
      onToggleLocale={() => setLocale((prev) => (prev === "en" ? "ar" : "en"))}
      onSelectTab={selectTab}
      onTabKeyDown={onTabKeyDown}
      onTabRef={(tab, el) => {
        tabRefs.current[tab] = el;
      }}
      onQuestionChange={setQuestion}
      onSubmit={submit}
      onSelectCitation={setSelected}
      onBilingualQueryChange={setBilingualQuery}
      onBilingualSubmit={submitBilingual}
      onSelectBilingualCitation={setBilingualSelected}
      onConfirmReviewItem={confirmItem}
    />
  );
}
