import type { EmailAttachment, ParsedEmail } from "./emlParser";

export type RiskLevel = "high" | "medium" | "info" | "low";

export interface UrlFlag {
  severity: Exclude<RiskLevel, "low">;
  code: string;
  message: string;
}

export interface ExtractedUrl {
  rawUrl: string;
  defangedUrl: string;
  host: string;
  defangedHost: string;
  protocol: string;
  source: "html" | "text";
  anchorText: string;
  risk: RiskLevel;
  flags: UrlFlag[];
}

export interface AttachmentRiskResult {
  filename: string;
  contentType: string;
  sizeBytes: number;
  sha256?: string;
  risk: RiskLevel;
  flags: UrlFlag[];
}

export interface IocAnalysisResult {
  urls: ExtractedUrl[];
  attachments: AttachmentRiskResult[];
  highRiskUrlCount: number;
  highRiskAttachmentCount: number;
}

const SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "rebrand.ly",
  "cutt.ly",
  "rb.gy",
  "shorturl.at",
]);

const HIGH_RISK_EXTENSIONS = new Set([
  "exe",
  "dll",
  "scr",
  "bat",
  "cmd",
  "ps1",
  "vbs",
  "vbe",
  "js",
  "jse",
  "wsf",
  "wsh",
  "hta",
  "msi",
  "msp",
  "iso",
  "img",
  "vhd",
  "vhdx",
  "lnk",
  "jar",
  "chm",
  "pif",
  "cpl",
]);

const MEDIUM_RISK_EXTENSIONS = new Set([
  "docm",
  "xlsm",
  "pptm",
  "dotm",
  "xltm",
  "html",
  "htm",
  "svg",
  "one",
]);

const ARCHIVE_EXTENSIONS = new Set(["zip", "rar", "7z", "tar", "gz", "tgz"]);

const BENIGN_DOC_EXTENSIONS = new Set([
  "pdf",
  "doc",
  "docx",
  "xls",
  "xlsx",
  "ppt",
  "pptx",
  "txt",
  "jpg",
  "jpeg",
  "png",
  "csv",
]);

export function defangDomain(host: string): string {
  return host.replace(/\./g, "[.]");
}

export function defangUrl(rawUrl: string): string {
  const protocolDefanged = rawUrl
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://");

  try {
    const parsed = new URL(rawUrl);
    if (!parsed.hostname) return protocolDefanged;
    const defangedHost = defangDomain(parsed.hostname);
    return protocolDefanged.replace(parsed.hostname, defangedHost);
  } catch {
    return protocolDefanged.replace(/\./g, "[.]");
  }
}

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&#x27;/gi, "'")
    .replace(/&nbsp;/gi, " ");
}

function stripTags(html: string): string {
  return decodeHtmlEntities(html.replace(/<[^>]*>/g, " "))
    .replace(/\s+/g, " ")
    .trim();
}

function isIpv4OrIpv6Host(host: string): boolean {
  const clean = host.replace(/^\[|\]$/g, "");
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean)) {
    return true;
  }
  if (clean.includes(":")) {
    return true;
  }
  return false;
}

function extractClaimedHostFromText(text: string): string | null {
  const trimmed = text.trim();
  if (!trimmed) return null;

  const urlMatch = trimmed.match(/https?:\/\/([A-Za-z0-9.-]+(?::\d+)?)/i);
  if (urlMatch) {
    return urlMatch[1].split(":")[0].toLowerCase();
  }

  // Match bare domain-like anchor text e.g. "portal.corp.example.org"
  const domainMatch = trimmed.match(
    /^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:\/.*)?$/
  );
  if (domainMatch) {
    return trimmed.split("/")[0].toLowerCase();
  }

  return null;
}

function hostsAlign(claimedHost: string, actualHost: string): boolean {
  const a = claimedHost.toLowerCase();
  const b = actualHost.toLowerCase();
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

function maxRisk(flags: UrlFlag[]): RiskLevel {
  if (flags.some((f) => f.severity === "high")) return "high";
  if (flags.some((f) => f.severity === "medium")) return "medium";
  if (flags.some((f) => f.severity === "info")) return "info";
  return "low";
}

function inspectUrl(
  rawUrl: string,
  source: "html" | "text",
  anchorText: string
): ExtractedUrl | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const flags: UrlFlag[] = [];

  if (source === "html" && anchorText) {
    const claimedHost = extractClaimedHostFromText(anchorText);
    if (claimedHost && !hostsAlign(claimedHost, host)) {
      flags.push({
        severity: "high",
        code: "HREF_MISMATCH",
        message: `Link text claims "${defangDomain(claimedHost)}" but href points to "${defangDomain(host)}".`,
      });
    }
  }

  if (isIpv4OrIpv6Host(host)) {
    flags.push({
      severity: "high",
      code: "IP_LITERAL",
      message: `URL uses a raw IP address (${defangDomain(host)}) instead of a domain name.`,
    });
  }

  if (host.includes("xn--") || /[^\x00-\x7f]/.test(rawUrl)) {
    flags.push({
      severity: "high",
      code: "PUNYCODE_HOMOGRAPH",
      message: `Hostname contains Punycode / IDN characters (${defangDomain(host)}), a common lookalike technique.`,
    });
  }

  if (parsed.username || parsed.password) {
    flags.push({
      severity: "high",
      code: "USERINFO_AT_TRICK",
      message: `URL includes "@" userinfo before the real host (${defangDomain(host)}) to disguise the destination.`,
    });
  }

  if (SHORTENER_DOMAINS.has(host)) {
    flags.push({
      severity: "medium",
      code: "URL_SHORTENER",
      message: `Uses URL shortener "${defangDomain(host)}", hiding the final destination.`,
    });
  }

  if (parsed.protocol === "http:") {
    flags.push({
      severity: "medium",
      code: "INSECURE_HTTP",
      message: "Uses unencrypted HTTP instead of HTTPS.",
    });
  }

  return {
    rawUrl,
    defangedUrl: defangUrl(rawUrl),
    host,
    defangedHost: defangDomain(host),
    protocol: parsed.protocol.replace(":", ""),
    source,
    anchorText,
    risk: maxRisk(flags),
    flags,
  };
}

export function extractUrlsFromEmail(parsed: ParsedEmail): ExtractedUrl[] {
  const results: ExtractedUrl[] = [];
  const seen = new Set<string>();

  if (parsed.htmlBody) {
    const anchorRegex =
      /<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
    let match: RegExpExecArray | null;
    while ((match = anchorRegex.exec(parsed.htmlBody)) !== null) {
      const rawHref = decodeHtmlEntities((match[1] ?? match[2] ?? match[3] ?? "").trim());
      const anchorText = stripTags(match[4] ?? "");
      const inspected = inspectUrl(rawHref, "html", anchorText);
      if (inspected) {
        const key = `html|${inspected.rawUrl}|${inspected.anchorText}`;
        if (!seen.has(key)) {
          seen.add(key);
          results.push(inspected);
        }
      }
    }
  }

  // Also scan plain-text body (and non-anchor URLs if plain text is absent)
  const textToScan = parsed.textBody || "";
  const urlRegex = /https?:\/\/[^\s<>"')\]}]+/gi;
  let textMatch: RegExpExecArray | null;
  while ((textMatch = urlRegex.exec(textToScan)) !== null) {
    const cleaned = textMatch[0].replace(/[.,;:!?]+$/, "");
    const inspected = inspectUrl(cleaned, "text", "");
    if (inspected) {
      const key = `text|${inspected.rawUrl}|`;
      if (!seen.has(key)) {
        seen.add(key);
        results.push(inspected);
      }
    }
  }

  return results;
}

export function analyzeAttachmentRisk(
  attachment: EmailAttachment & { sha256?: string }
): AttachmentRiskResult {
  const flags: UrlFlag[] = [];
  const lowerName = attachment.filename.toLowerCase().trim();
  const segments = lowerName.split(".").filter(Boolean);
  const finalExt = segments.length > 1 ? segments[segments.length - 1] : "";
  const prevExt = segments.length > 2 ? segments[segments.length - 2] : "";

  if (
    prevExt &&
    BENIGN_DOC_EXTENSIONS.has(prevExt) &&
    (HIGH_RISK_EXTENSIONS.has(finalExt) || MEDIUM_RISK_EXTENSIONS.has(finalExt))
  ) {
    flags.push({
      severity: "high",
      code: "DOUBLE_EXTENSION",
      message: `Double extension (.${prevExt}.${finalExt}) disguises an executable or active file as a document.`,
    });
  }

  if (HIGH_RISK_EXTENSIONS.has(finalExt)) {
    flags.push({
      severity: "high",
      code: "HIGH_RISK_EXT",
      message: `High-risk executable/script/disk-image extension (.${finalExt}).`,
    });
  } else if (MEDIUM_RISK_EXTENSIONS.has(finalExt)) {
    const isHtmlSmuggling =
      finalExt === "html" || finalExt === "htm" || finalExt === "svg";
    flags.push({
      severity: "medium",
      code: isHtmlSmuggling ? "HTML_SMUGGLING_RISK" : "MACRO_ENABLED_EXT",
      message: isHtmlSmuggling
        ? `HTML/SVG attachment (.${finalExt}) is commonly used for HTML smuggling and credential forms.`
        : `Macro-enabled Office file (.${finalExt}) can execute embedded VBA macros.`,
    });
  } else if (ARCHIVE_EXTENSIONS.has(finalExt)) {
    flags.push({
      severity: "info",
      code: "ARCHIVE_CONTAINER",
      message: `Archive attachment (.${finalExt}) may conceal nested payloads.`,
    });
  }

  if (
    finalExt === "pdf" &&
    attachment.contentType &&
    !attachment.contentType.includes("pdf") &&
    !attachment.contentType.includes("octet-stream")
  ) {
    flags.push({
      severity: "medium",
      code: "MIME_MISMATCH",
      message: `File claims .pdf extension but has MIME type "${attachment.contentType}".`,
    });
  }

  return {
    filename: attachment.filename,
    contentType: attachment.contentType,
    sizeBytes: attachment.sizeBytes,
    sha256: attachment.sha256,
    risk: maxRisk(flags),
    flags,
  };
}

export function analyzeIocs(
  parsed: ParsedEmail,
  hashedAttachments?: Array<EmailAttachment & { sha256?: string }>
): IocAnalysisResult {
  const urls = extractUrlsFromEmail(parsed);
  const attachments = (hashedAttachments ?? parsed.attachments).map(
    analyzeAttachmentRisk
  );

  return {
    urls,
    attachments,
    highRiskUrlCount: urls.filter((u) => u.risk === "high").length,
    highRiskAttachmentCount: attachments.filter((a) => a.risk === "high").length,
  };
}
