import { describe, expect, it } from "vitest";
import { SAMPLE_EMAILS } from "../../data/samples";
import { parseEml } from "../emlParser";
import {
  analyzeAttachmentRisk,
  analyzeIocs,
  defangUrl,
  extractUrlsFromEmail,
} from "../iocAnalysis";

describe("iocAnalysis", () => {
  it("defangs protocols and dots in URLs", () => {
    expect(defangUrl("https://evil.example.com/auth/login?a=1.2")).toBe(
      "hxxps://evil[.]example[.]com/auth/login?a=1.2"
    );
    expect(defangUrl("http://198.51.100.88/payload")).toBe(
      "hxxp://198[.]51[.]100[.]88/payload"
    );
  });

  it("detects href mismatch, IP-literal, HTTP, and Punycode in sample phish", () => {
    const sample = SAMPLE_EMAILS.find((s) => s.id === "phish-cred-harvest")!;
    const parsed = parseEml(sample.rawEml);
    const urls = extractUrlsFromEmail(parsed);

    const ipLink = urls.find((u) => u.host === "198.51.100.88");
    expect(ipLink).toBeDefined();
    expect(ipLink!.risk).toBe("high");
    expect(ipLink!.flags.map((f) => f.code)).toEqual(
      expect.arrayContaining(["HREF_MISMATCH", "IP_LITERAL", "INSECURE_HTTP"])
    );

    const punyLink = urls.find((u) =>
      u.host.includes("xn--micrsoft-login-xpb")
    );
    expect(punyLink).toBeDefined();
    expect(punyLink!.risk).toBe("high");
    expect(punyLink!.flags.map((f) => f.code)).toContain("PUNYCODE_HOMOGRAPH");
  });

  it("detects @ userinfo obfuscation and URL shorteners", () => {
    const parsed = parseEml(
      [
        "From: test@example.com",
        "Content-Type: text/plain",
        "",
        "Check https://corp.example.com@evil.example.net/login and https://bit.ly/3abc",
      ].join("\n")
    );
    const urls = extractUrlsFromEmail(parsed);
    expect(urls).toHaveLength(2);
    expect(urls[0].flags.map((f) => f.code)).toContain("USERINFO_AT_TRICK");
    expect(urls[1].flags.map((f) => f.code)).toContain("URL_SHORTENER");
  });

  it("flags double-extension .pdf.exe attachment as high risk", () => {
    const sample = SAMPLE_EMAILS.find(
      (s) => s.id === "phish-invoice-attachment"
    )!;
    const iocs = analyzeIocs(parseEml(sample.rawEml));
    expect(iocs.attachments).toHaveLength(1);
    expect(iocs.attachments[0].risk).toBe("high");
    expect(iocs.attachments[0].flags.map((f) => f.code)).toEqual(
      expect.arrayContaining(["DOUBLE_EXTENSION", "HIGH_RISK_EXT"])
    );
  });

  it("flags HTML attachments as medium smuggling risk and clean PDFs as low", () => {
    const htmlAtt = analyzeAttachmentRisk({
      filename: "secure-doc.html",
      contentType: "text/html",
      disposition: "attachment",
      sizeBytes: 1024,
      bytes: new Uint8Array([1, 2, 3]),
    });
    expect(htmlAtt.risk).toBe("medium");
    expect(htmlAtt.flags[0].code).toBe("HTML_SMUGGLING_RISK");

    const cleanPdf = analyzeAttachmentRisk({
      filename: "statement.pdf",
      contentType: "application/pdf",
      disposition: "attachment",
      sizeBytes: 1024,
      bytes: new Uint8Array([1, 2, 3]),
    });
    expect(cleanPdf.risk).toBe("low");
    expect(cleanPdf.flags).toHaveLength(0);
  });
});
