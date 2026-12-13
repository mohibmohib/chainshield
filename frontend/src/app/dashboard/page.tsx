"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ScanStatusBadge } from "@/components/SeverityBadge";
import { api, getStoredTokens } from "@/lib/api";
import type { Contract, Scan } from "@/types/api";

export default function DashboardPage() {
  const router = useRouter();
  const [contracts, setContracts] = useState<Contract[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const { accessToken } = getStoredTokens();
    if (!accessToken) {
      router.push("/login");
      return;
    }
    Promise.all([api.listContracts(), api.listScans()])
      .then(([cRes, sRes]) => {
        setContracts(cRes.items);
        setScans(sRes.items);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Failed to load dashboard.");
      })
      .finally(() => setLoading(false));
  }, [router]);

  const completedCount = scans.filter((s) => s.status === "completed").length;
  const activeCount = scans.filter(
    (s) => s.status === "pending" || s.status === "running"
  ).length;

  return (
    <main className="mx-auto max-w-6xl px-6 py-10">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Dashboard</h1>
          <p className="mt-1 text-sm text-slate-400">
            Overview of uploaded Solidity contracts and recent security scans.
          </p>
        </div>
        <Link
          href="/contracts"
          className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500"
        >
          Upload Contract
        </Link>
      </div>

      {error && (
        <div className="mt-6 rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="mt-8 grid gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <p className="text-xs text-slate-400">Uploaded Contracts</p>
          <p className="mt-2 text-3xl font-bold text-white">{contracts.length}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <p className="text-xs text-slate-400">Completed Scans</p>
          <p className="mt-2 text-3xl font-bold text-emerald-400">{completedCount}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <p className="text-xs text-slate-400">Active / Queued Scans</p>
          <p className="mt-2 text-3xl font-bold text-indigo-400">{activeCount}</p>
        </div>
      </div>

      <section className="mt-10">
        <h2 className="text-lg font-semibold text-white">Recent Scans</h2>
        {loading ? (
          <p className="mt-4 text-sm text-slate-400">Loading scans...</p>
        ) : scans.length === 0 ? (
          <div className="mt-4 rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-sm text-slate-400">
            No scans yet. Upload a Solidity contract to start your first scan.
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto rounded-xl border border-slate-800">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-900 text-xs uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-3">Scan ID</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Risk Score</th>
                  <th className="px-4 py-3">Analyzers</th>
                  <th className="px-4 py-3">Created</th>
                  <th className="px-4 py-3" />
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 bg-slate-950/60">
                {scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-900/50">
                    <td className="px-4 py-3 font-mono text-xs text-slate-300">
                      {scan.id.slice(0, 8)}...
                    </td>
                    <td className="px-4 py-3">
                      <ScanStatusBadge status={scan.status} />
                    </td>
                    <td className="px-4 py-3 text-slate-200">
                      {scan.risk_score !== null ? `${scan.risk_score} / 100` : "-"}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {(scan.configuration.analyzers || []).join(", ")}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {new Date(scan.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/scans/${scan.id}`}
                        className="text-xs font-medium text-emerald-400 hover:underline"
                      >
                        View Details
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </main>
  );
}
