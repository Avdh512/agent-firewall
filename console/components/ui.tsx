"use client";

import type { ReactNode } from "react";
import { pretty, type Tone } from "../lib/format";

export function Badge({
  children,
  tone = "muted",
  dot = false,
}: {
  children: ReactNode;
  tone?: Tone;
  dot?: boolean;
}) {
  return (
    <span className={`badge badge-${tone}${dot ? " badge-dot" : ""}`}>
      {children}
    </span>
  );
}

export function JsonBlock({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: unknown;
  hint?: string;
  tone?: "danger" | "default";
}) {
  if (value === undefined || value === null) return null;
  return (
    <div className={`json-block${tone === "danger" ? " json-danger" : ""}`}>
      <div className="json-head">
        <span>{label}</span>
        {hint ? <span className="json-hint">{hint}</span> : null}
      </div>
      <pre>{pretty(value)}</pre>
    </div>
  );
}

export function ErrorBanner({ message }: { message?: string | null }) {
  if (!message) return null;
  return (
    <div className="banner banner-error" role="alert">
      <span className="banner-mark">!</span>
      <span>{message}</span>
    </div>
  );
}

export function InfoBanner({
  children,
  tone = "info",
}: {
  children: ReactNode;
  tone?: "info" | "success" | "warning";
}) {
  return <div className={`banner banner-${tone}`}>{children}</div>;
}

export function LoadingLine({ label = "Loading..." }: { label?: string }) {
  return (
    <div className="loading-line">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({ title, body }: { title: string; body: string }) {
  return (
    <div className="empty">
      <div className="empty-icon" aria-hidden="true">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3" y="5" width="18" height="14" rx="3" />
          <path d="M3 9h18" />
          <path d="M8 14h8" />
        </svg>
      </div>
      <div className="empty-title">{title}</div>
      <div className="empty-body">{body}</div>
    </div>
  );
}

export function IconInbox({ size = 18 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M4 12h4l2 3h4l2-3h4" />
      <path d="M5 5h14l2 7v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-5l2-7Z" />
    </svg>
  );
}

export function IconList({ size = 18 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M8 6h12M8 12h12M8 18h12" />
      <circle cx="4" cy="6" r="1" />
      <circle cx="4" cy="12" r="1" />
      <circle cx="4" cy="18" r="1" />
    </svg>
  );
}

export function IconLedger({ size = 18 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M6 4h11a2 2 0 0 1 2 2v14H7a2 2 0 0 1-2-2V5a1 1 0 0 1 1-1Z" />
      <path d="M5 17a2 2 0 0 1 2-2h12" />
      <path d="M9 8h6" />
    </svg>
  );
}

export function IconRefresh({ size = 16 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M20 11a8 8 0 0 0-14.9-3" />
      <path d="M4 4v4h4" />
      <path d="M4 13a8 8 0 0 0 14.9 3" />
      <path d="M20 20v-4h-4" />
    </svg>
  );
}

export function IconSignOut({ size = 16 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4" />
      <path d="M15 8l4 4-4 4" />
      <path d="M19 12H9" />
    </svg>
  );
}

export function ShieldMark({ size = 34 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="af-shield" x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">
          <stop stopColor="#ff9a6b" />
          <stop offset="0.55" stopColor="#f25c2a" />
          <stop offset="1" stopColor="#c93a12" />
        </linearGradient>
      </defs>
      <path
        d="M32 4 55 13v17c0 15-9.6 25.4-23 30C18.6 55.4 9 45 9 30V13L32 4Z"
        fill="#1a2328"
        stroke="url(#af-shield)"
        strokeWidth="3"
      />
      <path
        d="M32 16 45 21v10c0 9-5.6 15.4-13 18.4C24.6 46.4 19 40 19 31V21l13-5Z"
        fill="none"
        stroke="#ffffff"
        strokeOpacity="0.16"
        strokeWidth="1.4"
      />
      <circle cx="32" cy="28" r="5.2" fill="#0d1317" stroke="#ff9a6b" strokeWidth="2.4" />
      <rect x="29.2" y="32" width="5.6" height="12" rx="2.8" fill="#0d1317" stroke="#ff9a6b" strokeWidth="2.4" />
    </svg>
  );
}

export function MetaItem({
  label,
  children,
  wide = false,
}: {
  label: string;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <div className={`meta-item${wide ? " meta-wide" : ""}`}>
      <div className="meta-label">{label}</div>
      <div className="meta-value">{children}</div>
    </div>
  );
}

export function JsonPreview({ value }: { value: unknown }) {
  return <pre className="json-inline">{pretty(value)}</pre>;
}
