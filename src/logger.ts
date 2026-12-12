import type { PublicCidrList, SyncTargetResult } from "./types.ts";

export type LogEvent =
  | {
      readonly event: "config_error";
      readonly reason: string;
    }
  | {
      readonly event: "rate_limited";
      readonly callerIp: string | null;
    }
  | {
      readonly event: "auth_failed";
      readonly callerIp: string | null;
    }
  | {
      readonly event: "validation_failed";
      readonly reason: string;
      readonly callerIp: string | null;
    }
  | {
      readonly event: "caller_ip_rejected";
      readonly reason: string;
      readonly callerIp: string | null;
      readonly cidrs: PublicCidrList;
    }
  | {
      readonly event: "ip_sync_completed";
      readonly ok: boolean;
      readonly callerIp: string | null;
      readonly cidrs: PublicCidrList;
      readonly results: ReadonlyArray<SyncTargetResult>;
    }
  | {
      readonly event: "unhandled_error";
      readonly error: string;
    };

function formatLogMessage(payload: LogEvent): string {
  switch (payload.event) {
    case "config_error":
      return `Configuration error: ${payload.reason}`;
    case "rate_limited":
      return `Rate limit exceeded (caller: ${payload.callerIp ?? "unknown"})`;
    case "auth_failed":
      return `Basic Auth failed (caller: ${payload.callerIp ?? "unknown"})`;
    case "validation_failed":
      return `Validation failed: ${payload.reason}`;
    case "caller_ip_rejected":
      return `Caller IP rejected: ${payload.reason}`;
    case "unhandled_error":
      return `Unhandled error: ${payload.error}`;
    case "ip_sync_completed": {
      const summary = payload.results.map((r) => `${r.name}=${r.status}`).join(", ");
      const state = payload.ok ? "ok" : "error";
      return `IP sync (${state}): ${payload.cidrs.join(", ")} [${summary}]`;
    }
  }
}

/**
 * Emits structured JSON log objects (including a top-level `message` for the
 * Cloudflare Workers Observability list view). Credentials and API tokens must
 * never be included in LogEvent payloads.
 */
export function logEvent(payload: LogEvent): void {
  const entry = {
    message: formatLogMessage(payload),
    ...payload,
  };

  switch (payload.event) {
    case "ip_sync_completed": {
      if (payload.ok) {
        console.info(entry);
      } else {
        console.error(entry);
      }
      return;
    }
    case "config_error":
    case "unhandled_error": {
      console.error(entry);
      return;
    }
    case "rate_limited":
    case "auth_failed":
    case "validation_failed":
    case "caller_ip_rejected": {
      console.warn(entry);
      return;
    }
  }
}
