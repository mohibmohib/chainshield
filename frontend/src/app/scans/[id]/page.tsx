"use client";

import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { ScanStatusBadge, SeverityBadge } from "@/components/SeverityBadge";
import { api, getStoredTokens } from "@/lib/api";
import type {
  AIExplanation,
  Finding,
  FindingSeverity,
  Report,
  Scan,
} from "@/types/api";

const SEVERITY_FILTERS: Array<FindingSeverity | "ALL"> = [
  "ALL",
  "Critical",
  "High",
  "Medium",
  "Low",
  "Informational",
];

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const scanId = params.id;

  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | "ALL">("ALL");
  const [explanations, setExplanations] = useState<Record<string, AIExplanation[]>>({});
  const [explainingId, setExplainingId] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [busyReport, setBusyReport] = useState(false);
  const [busyChain, setBusyChain] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadScanAndFindings = useCallback(async () => {
    try {
      const scanData = await api.getScan(scanId);
      setScan(scanData);
      const sev = severityFilter === "ALL" ? undefined : severityFilter;
      const findingData = await api.getScanFindings(scanId, sev);
      setFindings(findingData);
      if (scanData.status === "completed") {
        const reports = await api.listScanReports(scanId);
        if (reports.length > 0) {
          setReport(reports[0]);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan details.");
    }
  }, [scanId, severityFilter]);

  useEffect(() => {
    const { accessToken } = getStoredTokens();
    if (!accessToken) {
      router.push("/login");
      return;
    }
    loadScanAndFindings();
  }, [loadScanAndFindings, router]);

  useEffect(() => {
    if (!scan || (scan.status !== "pending" && scan.status !== "running")) {
      return;
    }
    const timer = setInterval(() => {
      loadScanAndFindings();
    }, 3000);
    return () => clearInterval(timer);
  }, [scan, loadScanAndFindings]);

  async function handleExplain(findingId: string) {
    setError(null);
    setExplainingId(findingId);
    try {
      const created = await api.explainFinding(findingId);
      setExplanations((prev) => ({
        ...prev,
        [findingId]: [created, ...(prev[findingId] || [])],
      }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "AI explanation failed.");
    } finally {
      setExplainingId(null);
    }
  }

  async function handleLoadExplanations(findingId: string) {
    try {
      const list = await api.getFindingExplanations(findingId);
      setExplanations((prev) => ({ ...prev, [findingId]: list }));
    } catch {
      // ignore if none
    }
  }

  async function handleGenerateReport() {
    setError(null);
    setBusyReport(true);
    try {
      const rep = await api.generateReport(scanId);
      setReport(rep);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate PDF report.");
    } finally {
      setBusyReport(false);
    }
  }

  async function handleDownloadReport() {
    if (!report) return;
    setError(null);
    try {
      const blob = await api.downloadReportBlob(report.id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `chainshield-report-${report.id}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed.");
    }
  }

  async function handleRegisterOnChain() {
    if (!report) return;
    setError(null);
    setBusyChain(true);
    try {
      const cert = await api.registerReport(report.id);
      setReport({ ...report, certificate: cert });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sepolia registration failed.");
    } finally {
      setBusyChain(false);
    }
  }

  async function handleRevokeOnChain() {
    if (!report) return;
    setError(null);
    setBusyChain(true);
    try {
      const cert = await api.revokeReport(report.id);
      setReport({ ...report, certificate: cert });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Revocation failed.");
    } finally {
      setBusyChain(false);
    }
  }

  return (
    <main className="mx-auto max-w-6xl px-6 py-10">
      {error && (
        <div className="mb-6 rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {!scan ? (
        <p className="text-sm text-slate-400">Loading scan...</p>
      ) : (
        <>
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex items-center gap-3">
                <h1 className="text-2xl font-bold text-white">Scan Details</h1>
                <ScanStatusBadge status={scan.status} />
              </div>
              <p className="mt-1 font-mono text-xs text-slate-400">{scan.id}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 px-5 py-3 text-right">
              <p className="text-xs text-slate-400">Risk Score (v1)</p>
              <p className="text-2xl font-bold text-white">
                {scan.risk_score !== null ? `${scan.risk_score} / 100` : "-"}
              </p>
            </div>
          </div>

          <section className="mt-6 rounded-xl border border-slate-800 bg-slate-900/50 p-5">
            <h2 className="text-sm font-semibold text-white">Analyzer Tool Runs</h2>
            <div className="mt-3 grid gap-3 sm:grid-cols-3">
              {scan.tool_runs.map((tr) => (
                <div
                  key={tr.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold uppercase text-slate-200">
                      {tr.tool_name}
                    </span>
                    <span className="text-slate-400">{tr.status}</span>
                  </div>
                  <p className="mt-1 text-slate-400">
                    Duration: {tr.duration_ms ?? "-"} ms
                  </p>
                  {tr.error_summary && (
                    <p className="mt-1 break-all text-amber-300">{tr.error_summary}</p>
                  )}
                </div>
              ))}
            </div>
          </section>

          {scan.status === "completed" && (
            <section className="mt-6 rounded-xl border border-slate-800 bg-slate-900/50 p-5">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    PDF Report & Sepolia Audit Registration
                  </h2>
                  <p className="mt-1 text-xs text-slate-400">
                    Generate a SHA-256 fingerprinted PDF report and optionally register it on
                    Ethereum Sepolia.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={handleGenerateReport}
                    disabled={busyReport}
                    className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    {busyReport ? "Generating..." : "Generate PDF Report"}
                  </button>
                  {report && (
                    <button
                      type="button"
                      onClick={handleDownloadReport}
                      className="rounded-lg border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
                    >
                      Download PDF
                    </button>
                  )}
                  {report && !report.certificate && (
                    <button
                      type="button"
                      onClick={handleRegisterOnChain}
                      disabled={busyChain}
                      className="rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
                    >
                      {busyChain ? "Submitting..." : "Register on Sepolia"}
                    </button>
                  )}
                  {report?.certificate?.registration_status === "confirmed" && (
                    <button
                      type="button"
                      onClick={handleRevokeOnChain}
                      disabled={busyChain}
                      className="rounded-lg border border-red-500/40 px-3.5 py-2 text-xs font-medium text-red-300 hover:bg-red-500/10 disabled:opacity-50"
                    >
                      Revoke Certificate
                    </button>
                  )}
                </div>
              </div>

              {report && (
                <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/70 p-4 text-xs text-slate-300">
                  <p>
                    <span className="text-slate-400">Report SHA-256:</span>{" "}
                    <span className="font-mono">{report.report_hash}</span>
                  </p>
                  {report.certificate && (
                    <div className="mt-2 space-y-1">
                      <p>
                        <span className="text-slate-400">On-Chain Audit ID:</span>{" "}
                        <span className="font-mono">
                          {report.certificate.onchain_record_id}
                        </span>
                      </p>
                      <p>
                        <span className="text-slate-400">Status:</span>{" "}
                        {report.certificate.registration_status} ({report.certificate.network})
                      </p>
                      {report.certificate.transaction_hash && (
                        <p>
                          <span className="text-slate-400">Tx Hash:</span>{" "}
                          <span className="font-mono">
                            {report.certificate.transaction_hash}
                          </span>
                        </p>
                      )}
                    </div>
                  )}
                </div>
              )}
            </section>
          )}

          <section className="mt-8">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <h2 className="text-lg font-semibold text-white">
                Findings ({findings.length})
              </h2>
              <div className="flex flex-wrap gap-2">
                {SEVERITY_FILTERS.map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setSeverityFilter(sev)}
                    className={`rounded-lg px-3 py-1 text-xs font-medium ${
                      severityFilter === sev
                        ? "bg-emerald-600 text-white"
                        : "border border-slate-700 text-slate-300 hover:bg-slate-800"
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-4 space-y-4">
              {findings.length === 0 ? (
                <p className="text-sm text-slate-400">
                  No findings match the current filter.
                </p>
              ) : (
                findings.map((f) => {
                  const aiList = explanations[f.id] || [];
                  return (
                    <div
                      key={f.id}
                      className="rounded-xl border border-slate-800 bg-slate-900/60 p-5"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <div className="flex items-center gap-2.5">
                            <SeverityBadge severity={f.severity} />
                            <h3 className="text-sm font-semibold text-white">
                              {f.title}
                            </h3>
                          </div>
                          <p className="mt-1 text-xs text-slate-400">
                            Tool: {f.tool_name} ({f.detector_id}) • Confidence:{" "}
                            {f.confidence || "N/A"} • Location:{" "}
                            {f.file_path || "contract.sol"}
                            {f.start_line ? `:${f.start_line}` : ""}
                          </p>
                        </div>

                        <div className="flex gap-2">
                          <button
                            type="button"
                            onClick={() => handleLoadExplanations(f.id)}
                            className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                          >
                            Load History
                          </button>
                          <button
                            type="button"
                            onClick={() => handleExplain(f.id)}
                            disabled={explainingId === f.id}
                            className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                          >
                            {explainingId === f.id ? "Explaining..." : "AI Explain"}
                          </button>
                        </div>
                      </div>

                      <p className="mt-3 text-sm text-slate-300">{f.description}</p>

                      {f.code_snippet && (
                        <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-300">
                          {f.code_snippet}
                        </pre>
                      )}

                      {aiList.length > 0 && (
                        <div className="mt-4 rounded-lg border border-indigo-500/30 bg-indigo-950/20 p-4 text-xs text-slate-200">
                          <p className="font-semibold text-indigo-300">
                            AI Advisory Explanation ({aiList[0].provider} /{" "}
                            {aiList[0].model}) — Advisory Only
                          </p>
                          <p className="mt-2">{aiList[0].explanation}</p>
                          <p className="mt-2">
                            <span className="font-semibold text-slate-300">
                              Potential Impact:
                            </span>{" "}
                            {aiList[0].potential_impact}
                          </p>
                          <p className="mt-1">
                            <span className="font-semibold text-slate-300">
                              Preconditions:
                            </span>{" "}
                            {aiList[0].preconditions}
                          </p>
                          <p className="mt-1">
                            <span className="font-semibold text-slate-300">
                              Suggested Remediation:
                            </span>{" "}
                            {aiList[0].suggested_fix}
                          </p>
                          <p className="mt-1">
                            <span className="font-semibold text-slate-300">
                              Validation Steps:
                            </span>{" "}
                            {aiList[0].validation_steps}
                          </p>
                          <p className="mt-1 text-slate-400">
                            <span className="font-semibold">Limitations:</span>{" "}
                            {aiList[0].limitations}
                          </p>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </section>
        </>
      )}
    </main>
  );
}
