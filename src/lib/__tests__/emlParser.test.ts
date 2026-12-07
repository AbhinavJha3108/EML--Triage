import { describe, expect, it } from "vitest";
import { getAllHeaderValues, parseEml } from "../emlParser";
import { SAMPLE_EMAILS } from "../../data/samples";

describe("parseEml", () => {
  it("parses folded headers and preserves multiple Received headers in order", () => {
    const raw = [
      "Received: from hop2.example.com by mx.example.org;",
      " Sat, 05 Dec 2026 07:10:00 +0000",
      "Received: from hop1.example.net by hop2.example.com;",
      " Sat, 05 Dec 2026 07:09:00 +0000",
      "From: Alice <alice@example.com>",
      "Subject: Hello",
      " line two",
      "",
      "Body text here.",
    ].join("\r\n");

    const parsed = parseEml(raw);
    expect(parsed.from).toBe("Alice <alice@example.com>");
    expect(parsed.subject).toBe("Hello line two");
    expect(parsed.textBody).toBe("Body text here.");

    const received = getAllHeaderValues(parsed.headers, "received");
    expect(received).toHaveLength(2);
    expect(received[0]).toContain("hop2.example.com");
    expect(received[1]).toContain("hop1.example.net");
  });

  it("decodes RFC 2047 base64 and quoted-printable headers", () => {
    const raw = [
      "Subject: =?UTF-8?B?W1VSR0VOVF0gUGFzc3dvcmQgRXhwaXJlcyBpbiAyIEhvdXJz?=",
      "From: =?UTF-8?Q?Security_Team?= <sec@example.com>",
      "",
      "Test",
    ].join("\n");

    const parsed = parseEml(raw);
    expect(parsed.subject).toBe("[URGENT] Password Expires in 2 Hours");
    expect(parsed.from).toBe("Security Team <sec@example.com>");
  });

  it("parses multipart/alternative + quoted-printable from sample phish", () => {
    const phish = SAMPLE_EMAILS.find((s) => s.id === "phish-cred-harvest")!;
    const parsed = parseEml(phish.rawEml);

    expect(parsed.subject).toBe("[URGENT] Password Expires in 2 Hours");
    expect(parsed.replyTo).toContain("xn--micrsoft-login-xpb.example.net");
    expect(parsed.textBody).toContain("Your corporate password expires in 2 hours.");
    expect(parsed.htmlBody).toContain("http://198.51.100.88/auth/login");
    expect(parsed.warnings).toHaveLength(0);
  });

  it("extracts base64 attachments with accurate byte payload", () => {
    const lure = SAMPLE_EMAILS.find((s) => s.id === "phish-invoice-attachment")!;
    const parsed = parseEml(lure.rawEml);

    expect(parsed.attachments).toHaveLength(1);
    const att = parsed.attachments[0];
    expect(att.filename).toBe("invoice_8842.pdf.exe");
    expect(att.contentType).toBe("application/octet-stream");
    expect(new TextDecoder().decode(att.bytes)).toBe(
      "Test attachment payload for SHA-256 verification"
    );
  });

  it("records a warning when multipart header has no boundary", () => {
    const raw = [
      "From: bad@example.com",
      "Content-Type: multipart/mixed",
      "",
      "orphan body",
    ].join("\n");

    const parsed = parseEml(raw);
    expect(parsed.warnings).toHaveLength(1);
    expect(parsed.warnings[0]).toContain("missing a boundary");
  });
});
