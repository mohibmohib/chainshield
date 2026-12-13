import Link from "next/link";

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-[calc(100vh-64px)] max-w-5xl flex-col items-center justify-center px-6 py-16 text-center">
      <span className="mb-4 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
        Ethereum Sepolia MVP
      </span>
      <h1 className="text-4xl font-bold tracking-tight text-white sm:text-5xl">
        ChainShield
      </h1>
      <p className="mt-4 max-w-2xl text-base text-slate-300">
        AI-assisted smart contract security analysis and cryptographic audit
        verification platform.
      </p>

      <div className="mt-8 flex flex-wrap justify-center gap-4">
        <Link
          href="/dashboard"
          className="rounded-lg bg-emerald-600 px-5 py-2.5 text-sm font-medium text-white hover:bg-emerald-500"
        >
          Open Dashboard
        </Link>
        <Link
          href="/verify"
          className="rounded-lg border border-slate-700 bg-slate-900 px-5 py-2.5 text-sm font-medium text-slate-200 hover:bg-slate-800"
        >
          Verify Audit Report
        </Link>
      </div>

      <div className="mt-12 grid w-full max-w-3xl gap-4 text-left sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="text-sm font-semibold text-white">Isolated Analysis</h2>
          <p className="mt-2 text-xs text-slate-400">
            Slither and custom Solidity rules executed in hardened,
            network-isolated workers.
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="text-sm font-semibold text-white">Advisory AI</h2>
          <p className="mt-2 text-xs text-slate-400">
            Structured vulnerability explanations and remediation guidance
            without altering scanner findings.
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="text-sm font-semibold text-white">On-Chain Proof</h2>
          <p className="mt-2 text-xs text-slate-400">
            SHA-256 PDF report fingerprints registered and verified on Ethereum
            Sepolia.
          </p>
        </div>
      </div>
    </main>
  );
}
