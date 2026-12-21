import type {
  ApprovalView,
  AuditResponse,
  ListResponse,
  PolicyView,
  Principal,
  ToolCall,
  ToolCallSummary,
  VerifyResponse,
} from "./types";

export class ApiError extends Error {
  status: number;
  code?: string;
  details?: unknown;

  constructor(message: string, status: number, code?: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

type Query = Record<string, string | number | boolean | null | undefined>;

function queryString(params: Query): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

function errorFromPayload(payload: unknown, status: number): ApiError {
  const maybe = payload as { error?: { message?: string; code?: string; details?: unknown } } | null;
  const body = maybe?.error;
  return new ApiError(
    body?.message || `Request failed with HTTP ${status}`,
    status,
    body?.code,
    body?.details,
  );
}

export class ApiClient {
  readonly baseUrl: string;
  readonly token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl.trim().replace(/\/+$/, "");
    this.token = token.trim();
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${this.token}`);
    headers.set("Accept", "application/json");
    if (init.body !== undefined) headers.set("Content-Type", "application/json");

    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, { ...init, headers, cache: "no-store" });
    } catch {
      throw new ApiError(
        `Could not reach the Agent Firewall API at ${this.baseUrl}. Is the gateway running?`,
        0,
        "network_error",
      );
    }

    const text = await response.text();
    let payload: unknown = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = text;
      }
    }
    if (!response.ok) throw errorFromPayload(payload, response.status);
    return payload as T;
  }

  me(): Promise<Principal> {
    return this.request<Principal>("/v1/me");
  }

  listApprovals(params: Query = {}): Promise<ListResponse<ApprovalView>> {
    return this.request<ListResponse<ApprovalView>>(
      `/v1/approvals${queryString({ limit: 50, ...params })}`,
    );
  }

  getApproval(approvalId: string): Promise<ApprovalView> {
    return this.request<ApprovalView>(`/v1/approvals/${encodeURIComponent(approvalId)}`);
  }

  decideApproval(approvalId: string, verdict: "approve" | "reject", comment?: string): Promise<ToolCall> {
    return this.request<ToolCall>(`/v1/approvals/${encodeURIComponent(approvalId)}`, {
      method: "POST",
      body: JSON.stringify({ verdict, comment: comment?.trim() ? comment.trim() : null }),
    });
  }

  listCalls(params: Query = {}): Promise<ListResponse<ToolCallSummary>> {
    return this.request<ListResponse<ToolCallSummary>>(
      `/v1/tool-calls${queryString({ limit: 50, ...params })}`,
    );
  }

  getCall(requestId: string): Promise<ToolCall> {
    return this.request<ToolCall>(`/v1/tool-calls/${encodeURIComponent(requestId)}`);
  }

  listPolicies(): Promise<{ items: PolicyView[]; total: number }> {
    return this.request<{ items: PolicyView[]; total: number }>("/v1/policies");
  }

  searchAudit(params: Query = {}): Promise<AuditResponse> {
    return this.request<AuditResponse>(`/v1/audit${queryString({ limit: 100, ...params })}`);
  }

  verifyAudit(): Promise<VerifyResponse> {
    return this.request<VerifyResponse>("/v1/audit/verify");
  }

  async exportAuditCsv(params: Query = {}): Promise<{ blob: Blob; filename: string }> {
    const headers = new Headers({ Authorization: `Bearer ${this.token}` });
    let response: Response;
    try {
      response = await fetch(
        `${this.baseUrl}/v1/audit${queryString({ export: "csv", limit: 1000, ...params })}`,
        { headers, cache: "no-store" },
      );
    } catch {
      throw new ApiError("Could not reach the Agent Firewall API to export audit events.", 0, "network_error");
    }
    if (!response.ok) {
      const text = await response.text();
      let payload: unknown = null;
      try {
        payload = JSON.parse(text);
      } catch {
        payload = text;
      }
      throw errorFromPayload(payload, response.status);
    }
    const disposition = response.headers.get("content-disposition") || "";
    const match = /filename="?([^";]+)"?/i.exec(disposition);
    return {
      blob: await response.blob(),
      filename: match?.[1] || "agent-firewall-audit.csv",
    };
  }
}

export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    const code = error.code ? ` [${error.code}]` : "";
    return `${error.message}${code}`;
  }
  if (error instanceof Error) return error.message;
  return "Something went wrong";
}
