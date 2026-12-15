export type Role = "owner" | "admin" | "analyst" | "viewer";
export const ROLE_RANK: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3, owner: 4 };
export const ROLES: Role[] = ["owner", "admin", "analyst", "viewer"];

export const atLeast = (role: Role | undefined, min: Role) => !!role && ROLE_RANK[role] >= ROLE_RANK[min];
/** Mirrors the backend rule (the server remains the authority). */
export const canAssign = (actor: Role | undefined, target: Role) =>
  !!actor && (actor === "owner" || ROLE_RANK[target] < ROLE_RANK[actor]);

export interface User {
  id: string; email: string; full_name: string; locale: "fr" | "en";
  is_platform_admin: boolean; email_verified: boolean; mfa_enabled: boolean; created_at: string;
}
export interface Org {
  id: string; name: string; slug: string; timezone: string; default_locale: string;
  currency: string; created_at: string; role: Role | null;
}
export interface Member { user_id: string; email: string; full_name: string; role: Role; joined_at: string }
export interface Invitation { id: string; email: string; role: Role; expires_at: string; created_at: string }
export interface AuditEntry {
  id: string; action: string; actor_user_id: string | null; target_type: string | null;
  target_id: string | null; details: Record<string, unknown> | null; created_at: string;
}
export interface TokenOut { access_token: string; expires_in: number; user: User }

export const TIMEZONES = [
  "Africa/Dakar", "Africa/Abidjan", "Africa/Bamako", "Africa/Conakry", "Africa/Lagos",
  "Africa/Casablanca", "Europe/Paris", "Europe/London", "UTC",
];

export type AssetType = "domain" | "subdomain" | "ip" | "web_app";
export type AuthState = "verified" | "pending" | "expired" | "unverified";
export type Method = "dns_txt" | "http_file" | "manual";
export type Profile = "light" | "standard" | "advanced";
export const ASSET_TYPES: AssetType[] = ["domain", "subdomain", "ip", "web_app"];

export interface Scope { max_profile: Profile; include_subdomains: boolean }
export interface EffectiveAuth {
  state: AuthState; source: "direct" | "inherited" | null; method: Method | null;
  expires_at: string | null; scope: Scope | null; parent: string | null;
}
export interface Asset {
  id: string; type: AssetType; value: string; label: string | null; group_name: string | null;
  notes: string | null; created_at: string; updated_at: string; authorization: EffectiveAuth;
}
export interface AssetList { items: Asset[]; total: number; limit: number; offset: number }
export interface AssetSummary {
  total: number; by_type: Record<AssetType, number>; verified: number; pending: number;
  expired: number; unverified: number; groups: string[];
}
export interface Authorization {
  id: string; method: Method; status: "pending" | "verified" | "revoked";
  state: "verified" | "pending" | "expired" | "revoked" | "challenge_expired";
  created_at: string; verified_at: string | null; expires_at: string | null; challenge_expires_at: string | null;
  scope: Scope; manual_signatory: string | null; manual_reference: string | null;
  last_checked_at: string | null; last_error: string | null;
  instructions: null | {
    kind: "dns_txt"; record_type: string; record_name: string; record_value: string;
  } | { kind: "http_file"; url: string; content: string };
}
export interface HistoryEntry { id: string; action: string; actor_user_id: string | null; details: Record<string, unknown> | null; created_at: string }

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export type FindingStatus = "open" | "in_progress" | "resolved" | "accepted_risk" | "false_positive";
export const FINDING_STATUSES: FindingStatus[] = ["open", "in_progress", "resolved", "accepted_risk", "false_positive"];
export type ScanStatus = "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";

export interface ScanTarget {
  id: string; asset_id: string; asset_value: string; asset_type: AssetType; status: string; error: string | null;
  notes: string[] | null; ran: string[] | null; results: ScanResults | null; finished_at: string | null;
  diff: ScanDiff | null;
}
export interface ScanResults {
  dns?: { a: string[]; aaaa: string[]; ns: string[]; mx: string[]; txt: string[]; caa: string[]; spf: string[]; dmarc: string[]; dkim: string[]; dnssec: boolean | null; failed: string[] };
  resolved_ips?: string[];
  tls?: TlsResult[];
  ports?: { skipped: string } | PortScan[];
}
export interface TlsResult {
  ip: string; port: number; reachable: boolean; error?: string;
  verification: { ok: boolean | null; error: string | null };
  negotiated?: { version: string; cipher: string | null; bits: number | null };
  cert?: { issuer_cn: string | null; issuer_org: string | null; not_after: string; days_left: number; key_type: string; key_bits: number; signature_hash: string; self_signed: boolean };
  protocols?: Record<string, boolean | null>;
}
export interface PortScan { ip: string; scanned: string; version_detection: boolean; open: { port: number; proto: string; service: string | null; product: string | null; version: string | null }[] }
export interface ScanDiff {
  ports?: { opened: { ip: string; port: number }[]; closed: { ip: string; port: number }[] };
  dns?: Record<string, { added: string[]; removed: string[] }>;
  tls?: { certificate_changed: string[] };
}
export interface Scan {
  id: string; profile: Profile; status: ScanStatus; trigger: string; created_at: string; started_at: string | null;
  finished_at: string | null; error: string | null; summary: Record<string, number>; target_count: number;
  asset_values: string[]; targets: ScanTarget[] | null;
}
export interface ScanList { items: Scan[]; total: number; limit: number; offset: number }
export interface Finding {
  id: string; ref: string; asset_id: string; asset_value: string; asset_type: AssetType; scan_id: string | null;
  check_id: string; category: "dns" | "tls" | "ports"; title: string; severity: Severity; confidence: "confirmed" | "likely";
  status: FindingStatus; status_note: string | null; description: string; impact: string; remediation: string;
  evidence: Record<string, unknown> | null; references: string[] | null; occurrences: number;
  first_detected_at: string; last_seen_at: string; last_verified_at: string; resolved_at: string | null;
}
export interface FindingList { items: Finding[]; total: number; limit: number; offset: number }
export interface SecuritySummary {
  open_by_severity: Record<Severity, number>; open_total: number; resolved_total: number; active_scans: number;
  scans_total: number; last_scan_at: string | null; last_scan_status: ScanStatus | null;
}

export type Level = "good" | "fair" | "poor" | "critical" | "unmeasured";
export interface AssetScore { asset_id: string; value: string; type: AssetType; score: number; last_measured_at: string | null; open_by_severity: Record<Severity, number> }
export interface ScoreOut {
  score: number | null; level: Level; assets_measured: number; assets_verified: number; oldest_measure_days: number | null;
  accepted_risk_count: number; open_by_severity: Record<Severity, number>; per_asset: AssetScore[];
  method_version: string; weights: Record<Severity, number>; confidence_factor: Record<string, number>;
}
export interface HistoryPoint { at: string; score: number; open_total: number }
export interface WeekPoint { week_start: string; new: number; resolved: number }
export interface Action { check_id: string; title: string; severity: Severity; count: number; assets: string[]; remediation: string; score_gain: number }
export interface Overview { score: ScoreOut; history: HistoryPoint[]; weekly: WeekPoint[]; actions: Action[] }
export interface Report {
  id: string; title: string; language: "fr" | "en"; status: string; score: number | null; size_bytes: number; sha256: string | null;
  parameters: Record<string, unknown>; created_at: string; created_by: string | null; error: string | null;
}
export interface ReportList { items: Report[]; total: number; limit: number; offset: number }
