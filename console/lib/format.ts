export function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function shortHash(hash?: string | null, length = 10): string {
  if (!hash) return "—";
  return hash.length > length ? `${hash.slice(0, length)}…` : hash;
}

export function humanize(value?: string | null): string {
  if (!value) return "—";
  const text = value.replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function relativeTime(iso?: string | null): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const deltaMs = date.getTime() - Date.now();
  const future = deltaMs > 0;
  const totalSeconds = Math.max(0, Math.round(Math.abs(deltaMs) / 1000));
  let text: string;
  if (totalSeconds < 60) text = `${totalSeconds}s`;
  else if (totalSeconds < 3600) text = `${Math.floor(totalSeconds / 60)}m`;
  else if (totalSeconds < 86400) text = `${Math.floor(totalSeconds / 3600)}h ${Math.floor((totalSeconds % 3600) / 60)}m`;
  else text = `${Math.floor(totalSeconds / 86400)}d ${Math.floor((totalSeconds % 86400) / 3600)}h`;
  return future ? `in ${text}` : `${text} ago`;
}

export function truncate(text: string, max = 140): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export type Tone = "ok" | "warn" | "bad" | "info" | "muted" | "violet" | "pink";

export function statusTone(value?: string | null): Tone {
  switch ((value || "").toLowerCase()) {
    case "succeeded":
    case "allow":
    case "approved":
    case "valid":
      return "ok";
    case "pending":
    case "pending_approval":
    case "require_approval":
      return "warn";
    case "modify":
      return "info";
    case "denied":
    case "deny":
    case "rejected":
    case "failed":
    case "invalid":
      return "bad";
    case "unknown":
      return "violet";
    case "expired":
    case "restricted":
      return "muted";
    default:
      return "muted";
  }
}

export function eventTone(type: string): Tone {
  if (type === "call.executed" || type === "approval.approved" || type === "policy.published") return "ok";
  if (type === "call.failed" || type === "call.unknown" || type === "call.denied" || type === "approval.rejected" || type === "approval.expired") {
    return type === "call.unknown" ? "violet" : type === "approval.expired" ? "muted" : "bad";
  }
  if (type.startsWith("approval.")) return "warn";
  if (type === "policy.decision" || type === "policy.recheck") return "info";
  return "pink";
}
