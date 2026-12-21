export type Principal = {
  kind: "agent" | "operator";
  id: string;
  tenant_id: string;
  name: string;
  role: string;
};

export type MatchedRule = {
  rule_id: string;
  base_effect: string;
  effect: string;
  reason: string;
  approvers: string[];
  expires_in: string;
  limits_exceeded: Array<Record<string, unknown>>;
};

export type Risk = {
  score?: number;
  reasons?: string[];
  judge_effect?: string;
  unavailable?: boolean;
  escalated?: boolean;
  final_decision?: string;
  model?: string;
  thresholds?: { approval?: number; deny?: number };
  [key: string]: unknown;
};

export type ToolCall = {
  request_id: string;
  status: string;
  decision?: string | null;
  reason?: string | null;
  rule_id?: string | null;
  policy_version?: number | null;
  matched_rules?: MatchedRule[];
  risk?: Risk | null;
  approval_id?: string | null;
  expires_at?: string | null;
  approvers?: string[];
  args_hash?: string | null;
  effective_args_hash?: string | null;
  args_preview?: Record<string, unknown> | null;
  effective_args_preview?: Record<string, unknown> | null;
  args?: Record<string, unknown> | null;
  effective_args?: Record<string, unknown> | null;
  result?: Record<string, unknown> | null;
  result_preview?: Record<string, unknown> | null;
  error?: string | null;
  recheck?: Record<string, unknown> | null;
  created_at?: string;
  updated_at?: string;
};

export type ToolCallSummary = {
  request_id: string;
  agent_id: string;
  user_id?: string | null;
  tool: string;
  status: string;
  decision?: string | null;
  reason?: string | null;
  rule_id?: string | null;
  policy_version?: number | null;
  approval_id?: string | null;
  args_preview: Record<string, unknown>;
  effective_args_preview?: Record<string, unknown> | null;
  args_hash: string;
  effective_args_hash?: string | null;
  result_preview?: Record<string, unknown> | null;
  error?: string | null;
  created_at: string;
  updated_at: string;
};

export type ApprovalView = {
  approval_id: string;
  request_id: string;
  status: string;
  verdict?: string | null;
  approver_id?: string | null;
  comment?: string | null;
  required_roles: string[];
  allowed?: boolean | null;
  reason: string;
  rule_id?: string | null;
  policy_version?: number | null;
  args_hash: string;
  expires_at: string;
  created_at: string;
  decided_at?: string | null;
  tool?: string | null;
  agent_id?: string | null;
  user_id?: string | null;
  args_preview?: Record<string, unknown> | null;
  effective_args_preview?: Record<string, unknown> | null;
};

export type ListResponse<T> = {
  items: T[];
  total: number;
  limit: number;
  offset: number;
};

export type AuditEvent = {
  id: string;
  seq: number;
  call_id?: string | null;
  type: string;
  payload: Record<string, unknown>;
  previous_hash: string;
  hash: string;
  created_at: string;
};

export type AuditResponse = ListResponse<AuditEvent> & { order: string };

export type VerifyResponse = {
  valid: boolean;
  tenant_id: string;
  events: number;
  events_checked: number;
  head_seq?: number | null;
  head_hash?: string | null;
  broken_at_seq?: number | null;
  reason?: string | null;
};

export type PolicyView = {
  policy_id: string;
  version: number;
  author: string;
  active: boolean;
  body_hash: string;
  created_at: string;
  activated_at: string;
  body?: string | null;
};
