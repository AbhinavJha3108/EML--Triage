export interface EmailHeader {
  name: string;
  lowerName: string;
  value: string;
}

export interface EmailAttachment {
  filename: string;
  contentType: string;
  disposition: string;
  sizeBytes: number;
  bytes: Uint8Array;
}

export interface ParsedEmail {
  headers: EmailHeader[];
  subject: string;
  from: string;
  to: string;
  replyTo: string;
  returnPath: string;
  date: string;
  messageId: string;
  textBody: string;
  htmlBody: string;
  attachments: EmailAttachment[];
  warnings: string[];
}

interface ParsedContentType {
  mimeType: string;
  params: Record<string, string>;
}

const MAX_MIME_DEPTH = 10;

export function normalizeLineEndings(input: string): string {
  return input.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

function splitHeadersAndBody(rawNormalized: string): {
  headerText: string;
  bodyText: string;
} {
  const separatorIdx = rawNormalized.indexOf("\n\n");
  if (separatorIdx === -1) {
    return { headerText: rawNormalized, bodyText: "" };
  }
  return {
    headerText: rawNormalized.slice(0, separatorIdx),
    bodyText: rawNormalized.slice(separatorIdx + 2),
  };
}

export function parseHeaders(headerText: string): EmailHeader[] {
  if (!headerText.trim()) return [];

  const rawLines = headerText.split("\n");
  const unfolded: string[] = [];

  for (const line of rawLines) {
    if ((line.startsWith(" ") || line.startsWith("\t")) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += " " + line.trim();
    } else {
      unfolded.push(line);
    }
  }

  const headers: EmailHeader[] = [];
  for (const line of unfolded) {
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) continue;
    const name = line.slice(0, colonIdx).trim();
    const rawValue = line.slice(colonIdx + 1).trim();
    headers.push({
      name,
      lowerName: name.toLowerCase(),
      value: decodeRfc2047(rawValue),
    });
  }

  return headers;
}

export function getHeaderValue(
  headers: EmailHeader[],
  name: string
): string {
  const target = name.toLowerCase();
  const found = headers.find((h) => h.lowerName === target);
  return found ? found.value : "";
}

export function getAllHeaderValues(
  headers: EmailHeader[],
  name: string
): string[] {
  const target = name.toLowerCase();
  return headers.filter((h) => h.lowerName === target).map((h) => h.value);
}

/**
 * Decodes RFC 2047 encoded-words such as =?UTF-8?B?...?= and =?UTF-8?Q?...?=.
 */
export function decodeRfc2047(input: string): string {
  // Collapse whitespace between adjacent encoded words per RFC 2047 section 6.2
  const collapsed = input.replace(/\?=\s+=\?/g, "?==?");
  return collapsed.replace(
    /=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g,
    (_match, charset: string, encoding: string, encodedText: string) => {
      try {
        let bytes: Uint8Array;
        if (encoding.toUpperCase() === "B") {
          bytes = decodeBase64ToBytes(encodedText);
        } else {
          const withSpaces = encodedText.replace(/_/g, " ");
          bytes = decodeQuotedPrintableToBytes(withSpaces);
        }
        return decodeBytesWithCharset(bytes, charset);
      } catch {
        return encodedText;
      }
    }
  );
}

export function parseHeaderParams(value: string): {
  main: string;
  params: Record<string, string>;
} {
  const parts: string[] = [];
  let current = "";
  let inQuotes = false;

  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (ch === '"' && value[i - 1] !== "\\") {
      inQuotes = !inQuotes;
      current += ch;
    } else if (ch === ";" && !inQuotes) {
      parts.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) {
    parts.push(current.trim());
  }

  const main = (parts[0] ?? "").toLowerCase();
  const params: Record<string, string> = {};

  for (let i = 1; i < parts.length; i++) {
    const eqIdx = parts[i].indexOf("=");
    if (eqIdx === -1) continue;
    const key = parts[i].slice(0, eqIdx).trim().toLowerCase();
    let val = parts[i].slice(eqIdx + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1);
    }
    params[key] = decodeRfc2047(val);
  }

  return { main, params };
}

function parseContentType(headers: EmailHeader[]): ParsedContentType {
  const raw = getHeaderValue(headers, "content-type");
  if (!raw) {
    return { mimeType: "text/plain", params: { charset: "utf-8" } };
  }
  const { main, params } = parseHeaderParams(raw);
  return {
    mimeType: main || "text/plain",
    params,
  };
}

export function decodeBase64ToBytes(base64: string): Uint8Array {
  const cleaned = base64.replace(/[^A-Za-z0-9+/=]/g, "");
  if (!cleaned) return new Uint8Array(0);

  if (typeof globalThis.atob === "function") {
    const binary = globalThis.atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  // Pure JS base64 fallback if atob is unavailable
  const alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i += 4) {
    const c1 = alphabet.indexOf(cleaned[i]);
    const c2 = alphabet.indexOf(cleaned[i + 1]);
    const c3 = cleaned[i + 2] === "=" ? -1 : alphabet.indexOf(cleaned[i + 2]);
    const c4 = cleaned[i + 3] === "=" ? -1 : alphabet.indexOf(cleaned[i + 3]);
    if (c1 < 0 || c2 < 0) break;
    out.push((c1 << 2) | (c2 >> 4));
    if (c3 >= 0) out.push(((c2 & 0x0f) << 4) | (c3 >> 2));
    if (c4 >= 0) out.push(((c3 & 0x03) << 6) | c4);
  }
  return new Uint8Array(out);
}

export function decodeQuotedPrintableToBytes(qp: string): Uint8Array {
  // Remove soft line breaks (= followed by \n)
  const unfolded = qp.replace(/=\n/g, "");
  const out: number[] = [];

  for (let i = 0; i < unfolded.length; i++) {
    const ch = unfolded[i];
    if (ch === "=" && i + 2 < unfolded.length) {
      const hex = unfolded.slice(i + 1, i + 3);
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        out.push(parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    out.push(unfolded.charCodeAt(i) & 0xff);
  }

  return new Uint8Array(out);
}

function asciiStringToBytes(str: string): Uint8Array {
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    bytes[i] = str.charCodeAt(i) & 0xff;
  }
  return bytes;
}

function decodeBytesWithCharset(bytes: Uint8Array, charset = "utf-8"): string {
  const normalized = charset.trim().toLowerCase() || "utf-8";
  try {
    return new TextDecoder(normalized).decode(bytes);
  } catch {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }
}

function decodeBodyBytes(rawBody: string, transferEncoding: string): Uint8Array {
  const enc = transferEncoding.trim().toLowerCase();
  if (enc === "base64") {
    return decodeBase64ToBytes(rawBody);
  }
  if (enc === "quoted-printable") {
    return decodeQuotedPrintableToBytes(rawBody);
  }
  return asciiStringToBytes(rawBody);
}

function splitMultipartBody(bodyText: string, boundary: string): string[] {
  const delimiter = `--${boundary}`;
  const closing = `--${boundary}--`;
  const lines = bodyText.split("\n");
  const parts: string[] = [];
  let collecting = false;
  let currentLines: string[] = [];

  for (const line of lines) {
    const trimmed = line.trimEnd();
    if (trimmed === closing) {
      if (collecting) {
        parts.push(currentLines.join("\n"));
      }
      break;
    }
    if (trimmed === delimiter) {
      if (collecting) {
        parts.push(currentLines.join("\n"));
      }
      collecting = true;
      currentLines = [];
      continue;
    }
    if (collecting) {
      currentLines.push(line);
    }
  }

  return parts;
}

function processMimeEntity(
  headers: EmailHeader[],
  bodyText: string,
  acc: {
    textParts: string[];
    htmlParts: string[];
    attachments: EmailAttachment[];
    warnings: string[];
  },
  depth: number
): void {
  if (depth > MAX_MIME_DEPTH) {
    acc.warnings.push(`Maximum MIME nesting depth (${MAX_MIME_DEPTH}) exceeded.`);
    return;
  }

  const contentType = parseContentType(headers);
  const transferEncoding = getHeaderValue(headers, "content-transfer-encoding");
  const rawDisposition = getHeaderValue(headers, "content-disposition");
  const dispositionParsed = rawDisposition
    ? parseHeaderParams(rawDisposition)
    : { main: "", params: {} };

  if (contentType.mimeType.startsWith("multipart/")) {
    const boundary = contentType.params.boundary;
    if (!boundary) {
      acc.warnings.push(
        `Multipart entity (${contentType.mimeType}) is missing a boundary parameter.`
      );
      return;
    }
    const rawParts = splitMultipartBody(bodyText, boundary);
    if (rawParts.length === 0) {
      acc.warnings.push(
        `No parts found for multipart boundary "${boundary}".`
      );
    }
    for (const rawPart of rawParts) {
      const split = splitHeadersAndBody(rawPart);
      const partHeaders = parseHeaders(split.headerText);
      processMimeEntity(partHeaders, split.bodyText, acc, depth + 1);
    }
    return;
  }

  const filename =
    dispositionParsed.params.filename || contentType.params.name || "";
  const isAttachment =
    dispositionParsed.main === "attachment" ||
    Boolean(filename) ||
    (!contentType.mimeType.startsWith("text/") &&
      contentType.mimeType !== "message/rfc822");

  const bytes = decodeBodyBytes(bodyText, transferEncoding);

  if (isAttachment) {
    acc.attachments.push({
      filename: filename || `unnamed-${acc.attachments.length + 1}.bin`,
      contentType: contentType.mimeType,
      disposition: dispositionParsed.main || "attachment",
      sizeBytes: bytes.byteLength,
      bytes,
    });
    return;
  }

  const charset = contentType.params.charset || "utf-8";
  const decodedText = decodeBytesWithCharset(bytes, charset);

  if (contentType.mimeType === "text/html") {
    acc.htmlParts.push(decodedText);
  } else {
    acc.textParts.push(decodedText);
  }
}

export function parseEml(rawInput: string): ParsedEmail {
  const normalized = normalizeLineEndings(rawInput);
  const { headerText, bodyText } = splitHeadersAndBody(normalized);
  const headers = parseHeaders(headerText);

  const acc = {
    textParts: [] as string[],
    htmlParts: [] as string[],
    attachments: [] as EmailAttachment[],
    warnings: [] as string[],
  };

  processMimeEntity(headers, bodyText, acc, 0);

  return {
    headers,
    subject: getHeaderValue(headers, "subject"),
    from: getHeaderValue(headers, "from"),
    to: getHeaderValue(headers, "to"),
    replyTo: getHeaderValue(headers, "reply-to"),
    returnPath: getHeaderValue(headers, "return-path"),
    date: getHeaderValue(headers, "date"),
    messageId: getHeaderValue(headers, "message-id"),
    textBody: acc.textParts.join("\n\n---\n\n"),
    htmlBody: acc.htmlParts.join("\n\n<!-- part -->\n\n"),
    attachments: acc.attachments,
    warnings: acc.warnings,
  };
}
