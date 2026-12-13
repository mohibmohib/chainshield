import type { FindingSeverity, ScanStatus } from "@/types/api";

const SEVERITY_STYLES: Record<FindingSeverity, string> = {
  Critical: "border-red-500/40 bg-red-500/15 text-red-300",
  High: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  Medium: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  Low: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  Informational: "border-slate-500/40 bg-slate-500/15 text-slate-300",
};

const STATUS_STYLES: Record<ScanStatus, string> = {
  pending: "border-slate-500/40 bg-slate-500/15 text-slate-300",
  running: "border-indigo-500/40 bg-indigo-500/15 text-indigo-300",
  completed: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  failed: "border-red-500/40 bg-red-500/15 text-red-300",
};

export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium capitalize ${STATUS_STYLES[status]}`}
    >
      {status}
    </span>
  );
}
