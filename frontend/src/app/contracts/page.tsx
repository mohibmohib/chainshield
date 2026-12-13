"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { api, getStoredTokens } from "@/lib/api";
import type { Contract } from "@/types/api";

export default function ContractsPage() {
  const router = useRouter();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [contracts, setContracts] = useState<Contract[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [selectedAnalyzers, setSelectedAnalyzers] = useState<string[]>([
    "slither",
    "custom",
  ]);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadContracts() {
    try {
      const res = await api.listContracts();
      setContracts(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load contracts.");
    }
  }

  useEffect(() => {
    const { accessToken } = getStoredTokens();
    if (!accessToken) {
      router.push("/login");
      return;
    }
    loadContracts();
  }, [router]);

  function toggleAnalyzer(tool: string) {
    setSelectedAnalyzers((prev) =>
      prev.includes(tool) ? prev.filter((t) => t !== tool) : [...prev, tool]
    );
  }

  async function handleUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!file) {
      setError("Please select a .sol file.");
      return;
    }
    setError(null);
    setUploading(true);
    try {
      await api.uploadContract(file, name);
      setFile(null);
      setName("");
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      await loadContracts();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed.");
    } finally {
      setUploading(false);
    }
  }

  async function handleStartScan(contractId: string) {
    if (selectedAnalyzers.length === 0) {
      setError("Select at least one analyzer.");
      return;
    }
    setError(null);
    try {
      const scan = await api.createScan(contractId, selectedAnalyzers);
      router.push(`/scans/${scan.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start scan.");
    }
  }

  async function handleDelete(contractId: string) {
    setError(null);
    try {
      await api.deleteContract(contractId);
      await loadContracts();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete contract.");
    }
  }

  return (
    <main className="mx-auto max-w-6xl px-6 py-10">
      <h1 className="text-2xl font-bold text-white">Smart Contracts</h1>
      <p className="mt-1 text-sm text-slate-400">
        Upload Solidity (.sol) files and launch isolated security scans.
      </p>

      {error && (
        <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
          {error}
        </div>
      )}

      <section className="mt-6 rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
        <h2 className="text-base font-semibold text-white">Upload Solidity File</h2>
        <form onSubmit={handleUpload} className="mt-4 grid gap-4 sm:grid-cols-3">
          <div>
            <label htmlFor="contract-name" className="block text-xs text-slate-300">
              Contract Name (optional)
            </label>
            <input
              id="contract-name"
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. VaultV1"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="contract-file" className="block text-xs text-slate-300">
              Solidity Source (.sol)
            </label>
            <input
              ref={fileInputRef}
              id="contract-file"
              type="file"
              accept=".sol"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="mt-1 w-full text-xs text-slate-300 file:mr-3 file:rounded-lg file:border-0 file:bg-slate-800 file:px-3 file:py-2 file:text-xs file:font-medium file:text-white hover:file:bg-slate-700"
            />
          </div>
          <div className="flex items-end">
            <button
              type="submit"
              disabled={uploading}
              className="w-full rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {uploading ? "Uploading..." : "Upload Contract"}
            </button>
          </div>
        </form>
      </section>

      <section className="mt-8">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h2 className="text-base font-semibold text-white">Your Contracts</h2>
          <div className="flex items-center gap-3 text-xs text-slate-300">
            <span>Analyzers:</span>
            {(["slither", "custom"] as const).map((tool) => (
              <label key={tool} className="flex items-center gap-1.5 capitalize">
                <input
                  type="checkbox"
                  checked={selectedAnalyzers.includes(tool)}
                  onChange={() => toggleAnalyzer(tool)}
                />
                {tool}
              </label>
            ))}
          </div>
        </div>

        <div className="mt-4 space-y-3">
          {contracts.length === 0 ? (
            <p className="text-sm text-slate-400">No contracts uploaded yet.</p>
          ) : (
            contracts.map((c) => (
              <div
                key={c.id}
                className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4"
              >
                <div>
                  <h3 className="text-sm font-semibold text-white">{c.name}</h3>
                  <p className="mt-1 text-xs text-slate-400">
                    {c.filename} • Pragma: {c.compiler_version || "N/A"} • SHA-256:{" "}
                    <span className="font-mono">{c.source_hash.slice(0, 16)}...</span>
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleStartScan(c.id)}
                    className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500"
                  >
                    Run Scan
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDelete(c.id)}
                    className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
                  >
                    Delete
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </section>
    </main>
  );
}
