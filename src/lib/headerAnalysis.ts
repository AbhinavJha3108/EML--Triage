import { getAllHeaderValues, type ParsedEmail } from "./emlParser";

export type AuthVerdict =
  | "pass"
  | "fail"
  | "softfail"
  | "neutral"
  | "none"
  | "temperror"
  | "permerror"
  | "bestguesspass"
  | "unknown";

export interface AuthCheck {
  verdict: AuthVerdict;
  detail: string;
  sourceHeader: string;
}

export interface SenderAlignment {
  fromAddress: string;
  fromDomain: string;
  replyToAddress: string;
  replyToDomain: string;
  returnPathAddress: string;
  returnPathDomain: string;
  replyToMismatch: boolean;
  returnPathMismatch: boolean;
  displayNameSpoof: boolean;
  displayNameClaimedDomain: string;
}

export interface ReceivedHop {
  hopNumber: number;
  fromHost: string;
  byHost: string;
  ip: string;
  protocol: string;
  timestampRaw: string;
  timestampIso: string;
  delaySeconds: number | null;
  anomaly: string | null;
  raw: string;
}

export interface HeaderAnalysisResult {
  spf: AuthCheck;
  dkim: AuthCheck;
  dmarc: AuthCheck;
  alignment: SenderAlignment;
  hops: ReceivedHop[];
  findings: Array<{
    severity: "high" | "medium" | "info";
    title: string;
    detail: string;
  }>;
}

const VALID_VERDICTS = new Set<string>([
  "pass",
  "fail",
  "softfail",
  "neutral",
  "none",
  "temperror",
  "permerror",
  "bestguesspass",
]);

function normalizeVerdict(raw: string | undefined): AuthVerdict {
  if (!raw) return "unknown";
  const lower = raw.toLowerCase();
  return VALID_VERDICTS.has(lower) ? (lower as AuthVerdict) : "unknown";
}

export function extractEmailAddress(headerValue: string): {
  displayName: string;
  address: string;
  domain: string;
} {
  const trimmed = headerValue.trim();
  if (!trimmed) {
    return { displayName: "", address: "", domain: "" };
  }

  // Match trailing RFC 5322 name-addr: "Display Name" <user@domain> (handles nested <...> inside quotes)
  const angleMatch = trimmed.match(/^(.*)<([^<>@\s]+@[^<>@\s]+)>\s*$/);
  let displayName = "";
  let address = "";

  if (angleMatch) {
    displayName = angleMatch[1].trim().replace(/^["']|["']$/g, "").trim();
    address = angleMatch[2].trim().toLowerCase();
  } else {
    const bareMatch = trimmed.match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
    if (bareMatch) {
      address = bareMatch[1].toLowerCase();
      displayName = trimmed.replace(bareMatch[0], "").trim().replace(/^["']|["']$/g, "");
    }
  }

  const atIdx = address.lastIndexOf("@");
  const domain = atIdx !== -1 ? address.slice(atIdx + 1) : "";
  return { displayName, address, domain };
}

/**
 * Checks whether a display name embeds an email address or domain different from fromDomain.
 */
function detectDisplayNameSpoof(
  displayName: string,
  fromDomain: string
): { spoofed: boolean; claimedDomain: string } {
  if (!displayName || !fromDomain) {
    return { spoofed: false, claimedDomain: "" };
  }
  const embeddedEmail = displayName.match(
    /([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))/
  );
  if (embeddedEmail) {
    const claimed = embeddedEmail[2].toLowerCase();
    if (claimed !== fromDomain && !fromDomain.endsWith(`.${claimed}`)) {
      return { spoofed: true, claimedDomain: claimed };
    }
  }
  return { spoofed: false, claimedDomain: "" };
}

function parseMechanismFromAuthResults(
  authHeaders: string[],
  mechanism: "spf" | "dkim" | "dmarc"
): AuthCheck {
  const pattern = new RegExp(`\\b${mechanism}=([a-zA-Z]+)([^;]*)`, "i");
  for (const header of authHeaders) {
    const match = header.match(pattern);
    if (match) {
      return {
        verdict: normalizeVerdict(match[1]),
        detail: match[2].trim(),
        sourceHeader: "Authentication-Results",
      };
    }
  }
  return {
    verdict: "unknown",
    detail: "Not reported in Authentication-Results",
    sourceHeader: "",
  };
}

function parseReceivedSpfFallback(headers: string[]): AuthCheck | null {
  for (const h of headers) {
    const match = h.match(/^\s*([a-zA-Z]+)\b(.*)$/);
    if (match) {
      const verdict = normalizeVerdict(match[1]);
      if (verdict !== "unknown") {
        return {
          verdict,
          detail: match[2].trim(),
          sourceHeader: "Received-SPF",
        };
      }
    }
  }
  return null;
}

/**
 * Parses `Received` headers and orders them chronologically (Hop 1 = origin).
 */
export function parseReceivedHops(receivedHeaders: string[]): ReceivedHop[] {
  if (receivedHeaders.length === 0) return [];

  // Mail servers prepend Received headers, so reverse to trace origin -> destination.
  const chronological = [...receivedHeaders].reverse();
  const hops: ReceivedHop[] = [];
  let prevMs: number | null = null;

  chronological.forEach((raw, idx) => {
    const fromMatch = raw.match(/\bfrom\s+([^\s(;]+)/i);
    const byMatch = raw.match(/\bby\s+([^\s(;]+)/i);
    const withMatch = raw.match(/\bwith\s+([A-Za-z0-9-]+)/i);

    const ipv4Match = raw.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    const ipv6Match = raw.match(/\b(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]{1,4}\b/);
    const ip = ipv4Match?.[0] ?? ipv6Match?.[0] ?? "";

    // Date usually follows the last semicolon in a Received header
    const semiIdx = raw.lastIndexOf(";");
    const timestampRaw = semiIdx !== -1 ? raw.slice(semiIdx + 1).trim() : "";
    const parsedMs = timestampRaw ? Date.parse(timestampRaw) : NaN;
    const validMs = Number.isFinite(parsedMs) ? parsedMs : null;

    let delaySeconds: number | null = null;
    let anomaly: string | null = null;

    if (validMs !== null && prevMs !== null) {
      delaySeconds = Math.round((validMs - prevMs) / 1000);
      if (delaySeconds < -5) {
        anomaly = `Negative clock skew (${delaySeconds}s): possible forged timestamp or unsynced server clock`;
      } else if (delaySeconds > 300) {
        anomaly = `High transit delay (${delaySeconds}s between hops)`;
      }
    } else if (!timestampRaw || validMs === null) {
      anomaly = "Missing or unparseable hop timestamp";
    }

    if (validMs !== null) {
      prevMs = validMs;
    }

    hops.push({
      hopNumber: idx + 1,
      fromHost: fromMatch?.[1] ?? "(unknown)",
      byHost: byMatch?.[1] ?? "(unknown)",
      ip,
      protocol: withMatch?.[1] ?? "",
      timestampRaw,
      timestampIso: validMs !== null ? new Date(validMs).toISOString() : "",
      delaySeconds,
      anomaly,
      raw,
    });
  });

  return hops;
}

export function analyzeHeaders(parsed: ParsedEmail): HeaderAnalysisResult {
  const authResultsHeaders = getAllHeaderValues(
    parsed.headers,
    "authentication-results"
  );
  const receivedSpfHeaders = getAllHeaderValues(parsed.headers, "received-spf");
  const receivedHeaders = getAllHeaderValues(parsed.headers, "received");

  let spf = parseMechanismFromAuthResults(authResultsHeaders, "spf");
  if (spf.verdict === "unknown" && receivedSpfHeaders.length > 0) {
    const fallback = parseReceivedSpfFallback(receivedSpfHeaders);
    if (fallback) spf = fallback;
  }

  const dkim = parseMechanismFromAuthResults(authResultsHeaders, "dkim");
  const dmarc = parseMechanismFromAuthResults(authResultsHeaders, "dmarc");

  const fromParsed = extractEmailAddress(parsed.from);
  const replyToParsed = extractEmailAddress(parsed.replyTo);
  const returnPathParsed = extractEmailAddress(parsed.returnPath);

  const replyToMismatch =
    Boolean(replyToParsed.domain && fromParsed.domain) &&
    replyToParsed.domain !== fromParsed.domain;

  const returnPathMismatch =
    Boolean(returnPathParsed.domain && fromParsed.domain) &&
    returnPathParsed.domain !== fromParsed.domain;

  const spoofCheck = detectDisplayNameSpoof(
    fromParsed.displayName,
    fromParsed.domain
  );

  const hops = parseReceivedHops(receivedHeaders);

  const findings: HeaderAnalysisResult["findings"] = [];

  if (dmarc.verdict === "fail") {
    findings.push({
      severity: "high",
      title: "DMARC verification failed",
      detail: dmarc.detail || "Sender failed DMARC policy alignment.",
    });
  }
  if (spf.verdict === "fail" || spf.verdict === "softfail") {
    findings.push({
      severity: spf.verdict === "fail" ? "high" : "medium",
      title: `SPF ${spf.verdict}`,
      detail: spf.detail || "Sending IP is not authorized for the envelope sender.",
    });
  }
  if (dkim.verdict === "fail" || dkim.verdict === "none") {
    findings.push({
      severity: dkim.verdict === "fail" ? "high" : "medium",
      title: `DKIM ${dkim.verdict}`,
      detail:
        dkim.verdict === "fail"
          ? "Cryptographic DKIM signature failed verification."
          : "No valid DKIM signature present on this message.",
    });
  }
  if (replyToMismatch) {
    findings.push({
      severity: "high",
      title: "Reply-To domain mismatch",
      detail: `From uses "${fromParsed.domain}", but Reply-To routes responses to "${replyToParsed.domain}".`,
    });
  }
  if (spoofCheck.spoofed) {
    findings.push({
      severity: "high",
      title: "Display-name email spoofing detected",
      detail: `Display name references "${spoofCheck.claimedDomain}", while actual sender domain is "${fromParsed.domain}".`,
    });
  }
  if (returnPathMismatch) {
    findings.push({
      severity: "info",
      title: "Return-Path differs from From domain",
      detail: `Bounce address domain "${returnPathParsed.domain}" differs from From "${fromParsed.domain}" (common in marketing/ESPs, suspicious if paired with auth failure).`,
    });
  }
  for (const hop of hops) {
    if (hop.anomaly) {
      findings.push({
        severity: hop.anomaly.startsWith("Negative") ? "medium" : "info",
        title: `Hop #${hop.hopNumber} timing anomaly`,
        detail: hop.anomaly,
      });
    }
  }

  return {
    spf,
    dkim,
    dmarc,
    alignment: {
      fromAddress: fromParsed.address,
      fromDomain: fromParsed.domain,
      replyToAddress: replyToParsed.address,
      replyToDomain: replyToParsed.domain,
      returnPathAddress: returnPathParsed.address,
      returnPathDomain: returnPathParsed.domain,
      replyToMismatch,
      returnPathMismatch,
      displayNameSpoof: spoofCheck.spoofed,
      displayNameClaimedDomain: spoofCheck.claimedDomain,
    },
    hops,
    findings,
  };
}
