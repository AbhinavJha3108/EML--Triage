import { describe, expect, it } from "vitest";
import { SAMPLE_EMAILS } from "../../data/samples";
import { parseEml } from "../emlParser";
import {
  analyzeHeaders,
  extractEmailAddress,
  parseReceivedHops,
} from "../headerAnalysis";

describe("headerAnalysis", () => {
  it("extracts display name, email address, and domain from From headers", () => {
    expect(
      extractEmailAddress('"IT Helpdesk" <no-reply@secure-it.example.com>')
    ).toEqual({
      displayName: "IT Helpdesk",
      address: "no-reply@secure-it.example.com",
      domain: "secure-it.example.com",
    });

    expect(extractEmailAddress("alerts@corp.example.org")).toEqual({
      displayName: "",
      address: "alerts@corp.example.org",
      domain: "corp.example.org",
    });
  });

  it("flags auth failures and Reply-To mismatch in the credential phish sample", () => {
    const sample = SAMPLE_EMAILS.find((s) => s.id === "phish-cred-harvest")!;
    const result = analyzeHeaders(parseEml(sample.rawEml));

    expect(result.spf.verdict).toBe("softfail");
    expect(result.dkim.verdict).toBe("none");
    expect(result.dmarc.verdict).toBe("fail");
    expect(result.alignment.fromDomain).toBe("secure-it.example.com");
    expect(result.alignment.replyToDomain).toBe(
      "xn--micrsoft-login-xpb.example.net"
    );
    expect(result.alignment.replyToMismatch).toBe(true);
    expect(result.alignment.returnPathMismatch).toBe(true);

    expect(result.hops).toHaveLength(2);
    expect(result.hops[0].fromHost).toBe("unknown-vps.example.net");
    expect(result.hops[0].ip).toBe("203.0.113.77");
    expect(result.hops[1].fromHost).toBe("mx2.corp-mail.example.com");
    expect(result.hops[1].delaySeconds).toBe(133);
  });

  it("passes SPF/DKIM/DMARC and alignment on the legitimate sample", () => {
    const sample = SAMPLE_EMAILS.find((s) => s.id === "legit-ci-alert")!;
    const result = analyzeHeaders(parseEml(sample.rawEml));

    expect(result.spf.verdict).toBe("pass");
    expect(result.dkim.verdict).toBe("pass");
    expect(result.dmarc.verdict).toBe("pass");
    expect(result.alignment.replyToMismatch).toBe(false);
    expect(result.alignment.returnPathMismatch).toBe(false);
    expect(result.findings).toHaveLength(0);
  });

  it("detects display-name spoofing when display name contains another domain", () => {
    const raw = [
      'From: "PayPal Billing <billing@paypal.example.com>" <scam@evil.example.net>',
      "To: victim@corp.example.org",
      "Subject: Account notice",
      "",
      "Hello",
    ].join("\n");

    const result = analyzeHeaders(parseEml(raw));
    expect(result.alignment.displayNameSpoof).toBe(true);
    expect(result.alignment.displayNameClaimedDomain).toBe(
      "paypal.example.com"
    );
    expect(
      result.findings.some((f) => f.title === "Display-name email spoofing detected")
    ).toBe(true);
  });

  it("uses Received-SPF fallback when Authentication-Results is absent", () => {
    const raw = [
      "Received-SPF: fail (example.org: domain does not designate 198.51.100.2)",
      "From: user@example.org",
      "",
      "Body",
    ].join("\n");

    const result = analyzeHeaders(parseEml(raw));
    expect(result.spf.verdict).toBe("fail");
    expect(result.spf.sourceHeader).toBe("Received-SPF");
  });

  it("detects negative clock skew in Received hop timestamps", () => {
    const hops = parseReceivedHops([
      "from hop2.example.com by mx.example.org; Sat, 05 Dec 2026 07:05:00 +0000",
      "from hop1.example.net by hop2.example.com; Sat, 05 Dec 2026 07:10:00 +0000",
    ]);

    expect(hops).toHaveLength(2);
    expect(hops[1].delaySeconds).toBe(-300);
    expect(hops[1].anomaly).toContain("Negative clock skew");
  });
});
