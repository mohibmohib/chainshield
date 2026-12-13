export type UserRole = "developer" | "admin";
export type ScanStatus = "pending" | "running" | "completed" | "failed";
export type FindingSeverity =
  | "Critical"
  | "High"
  | "Medium"
  | "Low"
  | "Informational";

export interface User {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface Contract {
  id: string;
  user_id: string;
  name: string;
  filename: string;
  source_hash: string;
  compiler_version: string | null;
  created_at: string;
}

export interface ScanToolRun {
  id: string;
  tool_name: string;
  tool_version: string | null;
  status: string;
  duration_ms: number | null;
  error_summary: string | null;
  created_at: string;
}

export interface Scan {
  id: string;
  contract_id: string;
  status: ScanStatus;
  risk_score: number | null;
  scanner_version: string | null;
  configuration: { analyzers?: string[] };
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  tool_runs: ScanToolRun[];
}

export interface Finding {
  id: string;
  scan_id: string;
  detector_id: string;
  tool_name: string;
  title: string;
  severity: FindingSeverity;
  confidence: string | null;
  description: string;
  file_path: string | null;
  start_line: number | null;
  end_line: number | null;
  code_snippet: string | null;
  remediation: string | null;
  created_at: string;
}

export interface AIExplanation {
  id: string;
  finding_id: string;
  provider: string;
  model: string;
  explanation: string;
  potential_impact: string;
  preconditions: string;
  suggested_fix: string;
  illustrative_fix: string | null;
  validation_steps: string;
  limitations: string;
  created_at: string;
}

export interface AuditCertificate {
  id: string;
  scan_id: string;
  report_id: string | null;
  report_hash: string;
  source_hash: string;
  contract_address: string;
  transaction_hash: string | null;
  network: string;
  onchain_record_id: string;
  registration_status: string;
  revoked_at: string | null;
  created_at: string;
}

export interface Report {
  id: string;
  scan_id: string;
  report_hash: string;
  status: string;
  created_at: string;
  certificate: AuditCertificate | null;
}

export interface PublicVerificationResponse {
  audit_id: string;
  valid: boolean;
  revoked: boolean;
  exists: boolean;
  report_hash: string | null;
  source_hash: string | null;
  contract_address: string | null;
  transaction_hash: string | null;
  network: string | null;
  registered_at: string | null;
  message: string;
}
