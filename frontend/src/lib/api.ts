import type {
  AIExplanation,
  AuditCertificate,
  Contract,
  Finding,
  FindingSeverity,
  PublicVerificationResponse,
  Report,
  Scan,
  TokenResponse,
  User,
  UserRole,
} from "@/types/api";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000/api/v1";

const ACCESS_KEY = "chainshield_access_token";
const REFRESH_KEY = "chainshield_refresh_token";
const USER_KEY = "chainshield_user";

export function getStoredTokens(): {
  accessToken: string | null;
  refreshToken: string | null;
} {
  if (typeof window === "undefined") {
    return { accessToken: null, refreshToken: null };
  }
  return {
    accessToken: localStorage.getItem(ACCESS_KEY),
    refreshToken: localStorage.getItem(REFRESH_KEY),
  };
}

export function getStoredUser(): User | null {
  if (typeof window === "undefined") return null;
  const raw = localStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as User;
  } catch {
    return null;
  }
}

export function saveAuthSession(data: TokenResponse): void {
  localStorage.setItem(ACCESS_KEY, data.access_token);
  localStorage.setItem(REFRESH_KEY, data.refresh_token);
  localStorage.setItem(USER_KEY, JSON.stringify(data.user));
}

export function clearAuthSession(): void {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
  localStorage.removeItem(USER_KEY);
}

async function tryRefreshToken(): Promise<string | null> {
  const { refreshToken } = getStoredTokens();
  if (!refreshToken) return null;

  const res = await fetch(`${API_BASE}/auth/refresh`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
  if (!res.ok) {
    clearAuthSession();
    return null;
  }
  const data = (await res.json()) as TokenResponse;
  saveAuthSession(data);
  return data.access_token;
}

async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  authRequired = true
): Promise<T> {
  const headers = new Headers(options.headers);
  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  if (authRequired) {
    const { accessToken } = getStoredTokens();
    if (accessToken) {
      headers.set("Authorization", `Bearer ${accessToken}`);
    }
  }

  let res = await fetch(`${API_BASE}${path}`, { ...options, headers });

  if (res.status === 401 && authRequired) {
    const newAccess = await tryRefreshToken();
    if (newAccess) {
      headers.set("Authorization", `Bearer ${newAccess}`);
      res = await fetch(`${API_BASE}${path}`, { ...options, headers });
    }
  }

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errBody = (await res.json()) as { detail?: string };
      if (errBody.detail) message = errBody.detail;
    } catch {
      // ignore non-JSON error
    }
    throw new Error(message);
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export const api = {
  register: (name: string, email: string, password: string) =>
    apiRequest<TokenResponse>(
      "/auth/register",
      { method: "POST", body: JSON.stringify({ name, email, password }) },
      false
    ),

  login: (email: string, password: string) =>
    apiRequest<TokenResponse>(
      "/auth/login",
      { method: "POST", body: JSON.stringify({ email, password }) },
      false
    ),

  logout: async () => {
    const { refreshToken } = getStoredTokens();
    if (refreshToken) {
      try {
        await apiRequest<void>("/auth/logout", {
          method: "POST",
          body: JSON.stringify({ refresh_token: refreshToken }),
        });
      } catch {
        // clear local session regardless
      }
    }
    clearAuthSession();
  },

  me: () => apiRequest<User>("/auth/me"),

  uploadContract: (file: File, name?: string) => {
    const form = new FormData();
    form.append("file", file);
    if (name && name.trim()) {
      form.append("name", name.trim());
    }
    return apiRequest<Contract>("/contracts/upload", {
      method: "POST",
      body: form,
    });
  },

  listContracts: () =>
    apiRequest<{ items: Contract[]; total: number }>("/contracts"),

  deleteContract: (id: string) =>
    apiRequest<void>(`/contracts/${id}`, { method: "DELETE" }),

  createScan: (contractId: string, analyzers: string[]) =>
    apiRequest<Scan>("/scans", {
      method: "POST",
      body: JSON.stringify({ contract_id: contractId, analyzers }),
    }),

  listScans: () => apiRequest<{ items: Scan[]; total: number }>("/scans"),

  getScan: (id: string) => apiRequest<Scan>(`/scans/${id}`),

  getScanFindings: (scanId: string, severity?: FindingSeverity) => {
    const query = severity ? `?severity=${encodeURIComponent(severity)}` : "";
    return apiRequest<Finding[]>(`/scans/${scanId}/findings${query}`);
  },

  explainFinding: (findingId: string) =>
    apiRequest<AIExplanation>(`/findings/${findingId}/explain`, {
      method: "POST",
    }),

  getFindingExplanations: (findingId: string) =>
    apiRequest<AIExplanation[]>(`/findings/${findingId}/explanations`),

  generateReport: (scanId: string) =>
    apiRequest<Report>(`/scans/${scanId}/report`, { method: "POST" }),

  listScanReports: (scanId: string) =>
    apiRequest<Report[]>(`/scans/${scanId}/reports`),

  getReport: (reportId: string) => apiRequest<Report>(`/reports/${reportId}`),

  downloadReportBlob: async (reportId: string): Promise<Blob> => {
    const { accessToken } = getStoredTokens();
    const headers = new Headers();
    if (accessToken) {
      headers.set("Authorization", `Bearer ${accessToken}`);
    }
    let res = await fetch(`${API_BASE}/reports/${reportId}/download`, {
      headers,
    });
    if (res.status === 401) {
      const newAccess = await tryRefreshToken();
      if (newAccess) {
        headers.set("Authorization", `Bearer ${newAccess}`);
        res = await fetch(`${API_BASE}/reports/${reportId}/download`, {
          headers,
        });
      }
    }
    if (!res.ok) {
      throw new Error(`Failed to download report (${res.status})`);
    }
    return res.blob();
  },

  registerReport: (reportId: string) =>
    apiRequest<AuditCertificate>(`/reports/${reportId}/register`, {
      method: "POST",
    }),

  revokeReport: (reportId: string) =>
    apiRequest<AuditCertificate>(`/reports/${reportId}/revoke`, {
      method: "POST",
    }),

  verifyReport: (auditId: string, reportHash: string) =>
    apiRequest<PublicVerificationResponse>(
      "/verify",
      {
        method: "POST",
        body: JSON.stringify({ audit_id: auditId, report_hash: reportHash }),
      },
      false
    ),

  adminListUsers: () => apiRequest<User[]>("/admin/users"),

  adminUpdateRole: (userId: string, role: UserRole) =>
    apiRequest<User>(`/admin/users/${userId}/role`, {
      method: "PATCH",
      body: JSON.stringify({ role }),
    }),
};
