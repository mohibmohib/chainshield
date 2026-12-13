"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import { sha256FileHex } from "@/lib/hash";
import type { PublicVerificationResponse } from "@/types/api";

export default function VerifyPage() {
  const [auditId, setAuditId] = useState("");
  const [reportHash, setReportHash] = useState("");
  const [result, setResult] = useState<PublicVerificationResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    try {
      const digest = await sha256FileHex(file);
      setReportHash(digest);
    } catch {
      setError("Failed to compute SHA-256 hash in browser.");
    }
  }

  async function handleVerify(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setResult(null);
    setLoading(true);
    try {
      const res = await api.verifyReport(auditId.trim(), reportHash.trim());
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="mx-auto max-w-2xl px-6 py-12">
      <h1 className="text-2xl font-bold text-white">Public Audit Verification</h1>
      <p className="mt-2 text-sm text-slate-400">
        Verify that a ChainShield PDF report matches the SHA-256 fingerprint
        registered on Ethereum Sepolia. PDF hashing runs locally in your browser.
      </p>

      {error && (
        <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
          {error}
        </div>
      )}

      <form
        onSubmit={handleVerify}
        className="mt-6 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-6"
      >
        <div>
          <label htmlFor="audit-id" className="block text-xs font-medium text-slate-300">
            On-Chain Audit ID (0x bytes32)
          </label>
          <input
            id="audit-id"
            type="text"
            required
            value={auditId}
            onChange={(e) => setAuditId(e.target.value)}
            placeholder="0x..."
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="pdf-file" className="block text-xs font-medium text-slate-300">
            Select PDF Report (optional — auto-computes SHA-256 locally)
          </label>
          <input
            id="pdf-file"
            type="file"
            accept=".pdf"
            onChange={handleFileSelect}
            className="mt-1 w-full text-xs text-slate-300 file:mr-3 file:rounded-lg file:border-0 file:bg-slate-800 file:px-3 file:py-2 file:text-xs file:font-medium file:text-white hover:file:bg-slate-700"
          />
        </div>

        <div>
          <label htmlFor="report-hash" className="block text-xs font-medium text-slate-300">
            Report SHA-256 Hash
          </label>
          <input
            id="report-hash"
            type="text"
            required
            value={reportHash}
            onChange={(e) => setReportHash(e.target.value)}
            placeholder="64-character hex SHA-256"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full rounded-lg bg-emerald-600 py-2.5 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
        >
          {loading ? "Verifying..." : "Verify Against Registry"}
        </button>
      </form>

      {result && (
        <div
          className={`mt-6 rounded-xl border p-5 text-sm ${
            result.valid
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
              : "border-red-500/40 bg-red-500/10 text-red-200"
          }`}
        >
          <p className="font-semibold">
            {result.valid ? "VERIFIED" : result.revoked ? "REVOKED" : "NOT VALID"}
          </p>
          <p className="mt-1 text-xs">{result.message}</p>
          {result.exists && (
            <div className="mt-3 space-y-1 font-mono text-xs text-slate-300">
              <p>Registered Report Hash: {result.report_hash}</p>
              <p>Source Hash: {result.source_hash}</p>
              <p>Network: {result.network}</p>
              {result.transaction_hash && <p>Tx: {result.transaction_hash}</p>}
            </div>
          )}
        </div>
      )}
    </main>
  );
}
