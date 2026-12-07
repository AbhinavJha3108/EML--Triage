import type { ParsedEmail } from "./emlParser";
import type { HeaderAnalysisResult } from "./headerAnalysis";
import { defangDomain, type IocAnalysisResult } from "./iocAnalysis";

export type OverallVerdict = "HIGH" | "MEDIUM" | "LOW";

export interface ScoreReason {
  points: number;
  category: "Auth" | "Headers" | "URLs" | "Attachments";
  description: string;
}

export interface RiskScoreResult {
  score: number;
  verdict: OverallVerdict;
  reasons: ScoreReason[];
}

export interface TriageInput {
  filename: string;
  sizeBytes: number;
  emlSha256: string;
  parsed: ParsedEmail;
  headerAnalysis: HeaderAnalysisResult;
  iocAnalysis: IocAnalysisResult;
}

export function computeRiskScore(
  headerAnalysis: HeaderAnalysisResult,
  iocAnalysis: IocAnalysisResult
): RiskScoreResult {
  const reasons: ScoreReason[] = [];

  if (headerAnalysis.dmarc.verdict === "fail") {
    reasons.push({
      points: 25,
      category: "Auth",
      description: "DMARC verification failed",
    });
  }

  if (headerAnalysis.spf.verdict === "fail") {
    reasons.push({
      points: 20,
      category: "Auth",
      description: "SPF verification failed",
    });
  } else if (headerAnalysis.spf.verdict === "softfail") {
    reasons.push({
      points: 12,
      category: "Auth",
      description: "SPF softfail reported",
    });
  }

  if (headerAnalysis.dkim.verdict === "fail") {
    reasons.push({
      points: 20,
      category: "Auth",
      description: "DKIM signature verification failed",
    });
  } else if (headerAnalysis.dkim.verdict === "none") {
    reasons.push({
      points: 8,
      category: "Auth",
      description: "No DKIM signature present",
    });
  }

  if (headerAnalysis.alignment.replyToMismatch) {
    reasons.push({
      points: 20,
      category: "Headers",
      description: `Reply-To domain (${defangDomain(headerAnalysis.alignment.replyToDomain)}) differs from From domain`,
    });
  }

  if (headerAnalysis.alignment.displayNameSpoof) {
    reasons.push({
      points: 25,
      category: "Headers",
      description: `Display name spoofs domain "${defangDomain(headerAnalysis.alignment.displayNameClaimedDomain)}"`,
    });
  }

  if (
    headerAnalysis.hops.some((h) => h.anomaly?.startsWith("Negative clock skew"))
  ) {
    reasons.push({
      points: 10,
      category: "Headers",
      description: "Negative clock skew detected in Received hop chain",
    });
  }

  // Deduplicate URL flag codes across links so repeated footer links don't inflate score artificially
  const seenUrlCodes = new Set<string>();
  for (const url of iocAnalysis.urls) {
    for (const flag of url.flags) {
      if (seenUrlCodes.has(flag.code)) continue;
      seenUrlCodes.add(flag.code);

      if (flag.code === "HREF_MISMATCH") {
        reasons.push({
          points: 25,
          category: "URLs",
          description: "HTML anchor text does not match actual href destination",
        });
      } else if (flag.code === "IP_LITERAL") {
        reasons.push({
          points: 20,
          category: "URLs",
          description: "Link points to a raw IP address",
        });
      } else if (flag.code === "PUNYCODE_HOMOGRAPH") {
        reasons.push({
          points: 20,
          category: "URLs",
          description: "Link uses Punycode/IDN homograph hostname",
        });
      } else if (flag.code === "USERINFO_AT_TRICK") {
        reasons.push({
          points: 20,
          category: "URLs",
          description: 'Link uses "@" userinfo obfuscation',
        });
      } else if (flag.code === "URL_SHORTENER") {
        reasons.push({
          points: 10,
          category: "URLs",
          description: "Link uses a URL shortener service",
        });
      } else if (flag.code === "INSECURE_HTTP") {
        reasons.push({
          points: 5,
          category: "URLs",
          description: "Link uses unencrypted HTTP",
        });
      }
    }
  }

  const seenAttCodes = new Set<string>();
  for (const att of iocAnalysis.attachments) {
    for (const flag of att.flags) {
      const key = `${att.filename}:${flag.code}`;
      if (seenAttCodes.has(key)) continue;
      seenAttCodes.add(key);

      if (flag.code === "DOUBLE_EXTENSION") {
        reasons.push({
          points: 30,
          category: "Attachments",
          description: `Attachment "${att.filename}" uses a deceptive double extension`,
        });
      } else if (flag.code === "HIGH_RISK_EXT") {
        reasons.push({
          points: 30,
          category: "Attachments",
          description: `Attachment "${att.filename}" has a high-risk executable/script extension`,
        });
      } else if (flag.code === "HTML_SMUGGLING_RISK") {
        reasons.push({
          points: 15,
          category: "Attachments",
          description: `Attachment "${att.filename}" poses an HTML/SVG smuggling risk`,
        });
      } else if (flag.code === "MACRO_ENABLED_EXT") {
        reasons.push({
          points: 15,
          category: "Attachments",
          description: `Attachment "${att.filename}" is macro-enabled`,
        });
      } else if (flag.code === "MIME_MISMATCH") {
        reasons.push({
          points: 10,
          category: "Attachments",
          description: `Attachment "${att.filename}" has a MIME/extension mismatch`,
        });
      }
    }
  }

  const rawSum = reasons.reduce((sum, r) => sum + r.points, 0);
  const score = Math.min(100, rawSum);
  const verdict: OverallVerdict =
    score >= 50 ? "HIGH" : score >= 20 ? "MEDIUM" : "LOW";

  return { score, verdict, reasons };
}

export function buildMarkdownReport(
  input: TriageInput,
  risk: RiskScoreResult
): string {
  const lines: string[] = [
    "# EML Triage Report",
    "",
    `- **Generated:** ${new Date().toISOString()}`,
    `- **File:** \`${input.filename}\` (${input.sizeBytes} bytes)`,
    `- **EML SHA-256:** \`${input.emlSha256}\``,
    `- **Verdict:** **${risk.verdict}** (Risk Score: **${risk.score}/100**)`,
    "",
    "## Envelope Summary",
    `- **Subject:** ${input.parsed.subject || "(none)"}`,
    `- **From:** \`${input.parsed.from || "(none)"}\``,
    `- **Reply-To:** \`${input.parsed.replyTo || "(not set)"}\``,
    `- **Return-Path:** \`${input.parsed.returnPath || "(not set)"}\``,
    `- **To:** \`${input.parsed.to || "(none)"}\``,
    `- **Date:** ${input.parsed.date || "(none)"}`,
    `- **Message-ID:** \`${input.parsed.messageId || "(none)"}\``,
    "",
    "## Authentication (Header-Reported)",
    `- **SPF:** ${input.headerAnalysis.spf.verdict.toUpperCase()} (${input.headerAnalysis.spf.detail || "no details"})`,
    `- **DKIM:** ${input.headerAnalysis.dkim.verdict.toUpperCase()} (${input.headerAnalysis.dkim.detail || "no details"})`,
    `- **DMARC:** ${input.headerAnalysis.dmarc.verdict.toUpperCase()} (${input.headerAnalysis.dmarc.detail || "no details"})`,
    "",
    "## Score Breakdown",
  ];

  if (risk.reasons.length === 0) {
    lines.push("- No risk indicators triggered (0 points).");
  } else {
    for (const r of risk.reasons) {
      lines.push(`- **+${r.points} [${r.category}]** ${r.description}`);
    }
  }

  lines.push("", "## Extracted URLs (Defanged)");
  if (input.iocAnalysis.urls.length === 0) {
    lines.push("- None detected.");
  } else {
    for (const u of input.iocAnalysis.urls) {
      const codes =
        u.flags.length > 0 ? u.flags.map((f) => f.code).join(", ") : "NONE";
      lines.push(
        `- [${u.risk.toUpperCase()}] \`${u.defangedUrl}\` (source: ${u.source}, flags: ${codes})`
      );
    }
  }

  lines.push("", "## Attachments");
  if (input.iocAnalysis.attachments.length === 0) {
    lines.push("- None.");
  } else {
    for (const att of input.iocAnalysis.attachments) {
      const codes =
        att.flags.length > 0 ? att.flags.map((f) => f.code).join(", ") : "CLEAN";
      lines.push(
        `- [${att.risk.toUpperCase()}] \`${att.filename}\` (${att.contentType}, ${att.sizeBytes} bytes) | SHA-256: \`${att.sha256 ?? "n/a"}\` | flags: ${codes}`
      );
    }
  }

  lines.push("", "## Mail Routing Hops (Origin -> Destination)");
  if (input.headerAnalysis.hops.length === 0) {
    lines.push("- No Received headers present.");
  } else {
    for (const hop of input.headerAnalysis.hops) {
      lines.push(
        `- Hop #${hop.hopNumber}: from \`${hop.fromHost}\` (${hop.ip || "no IP"}) -> by \`${hop.byHost}\` at ${hop.timestampIso || hop.timestampRaw || "unknown"}${hop.anomaly ? ` [ANOMALY: ${hop.anomaly}]` : ""}`
      );
    }
  }

  return lines.join("\n");
}

export function buildJsonReport(
  input: TriageInput,
  risk: RiskScoreResult
): string {
  const payload = {
    generatedAt: new Date().toISOString(),
    file: {
      name: input.filename,
      sizeBytes: input.sizeBytes,
      sha256: input.emlSha256,
    },
    verdict: risk,
    envelope: {
      subject: input.parsed.subject,
      from: input.parsed.from,
      replyTo: input.parsed.replyTo,
      returnPath: input.parsed.returnPath,
      to: input.parsed.to,
      date: input.parsed.date,
      messageId: input.parsed.messageId,
    },
    authentication: {
      spf: input.headerAnalysis.spf,
      dkim: input.headerAnalysis.dkim,
      dmarc: input.headerAnalysis.dmarc,
      alignment: input.headerAnalysis.alignment,
    },
    urls: input.iocAnalysis.urls.map((u) => ({
      defangedUrl: u.defangedUrl,
      defangedHost: u.defangedHost,
      source: u.source,
      anchorText: u.anchorText,
      risk: u.risk,
      flags: u.flags,
    })),
    attachments: input.iocAnalysis.attachments.map((att) => ({
      filename: att.filename,
      contentType: att.contentType,
      sizeBytes: att.sizeBytes,
      sha256: att.sha256,
      risk: att.risk,
      flags: att.flags,
    })),
    hops: input.headerAnalysis.hops.map((h) => ({
      hopNumber: h.hopNumber,
      fromHost: h.fromHost,
      byHost: h.byHost,
      ip: h.ip,
      protocol: h.protocol,
      timestampIso: h.timestampIso,
      delaySeconds: h.delaySeconds,
      anomaly: h.anomaly,
    })),
  };
  return JSON.stringify(payload, null, 2);
}
