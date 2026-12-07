import { describe, expect, it } from "vitest";
import { SAMPLE_EMAILS } from "../../data/samples";
import { parseEml } from "../emlParser";
import { sha256HexFromBytes } from "../hash";
import { analyzeHeaders } from "../headerAnalysis";
import { analyzeIocs } from "../iocAnalysis";
import {
  buildJsonReport,
  buildMarkdownReport,
  computeRiskScore,
} from "../triageReport";

async function runFullPipeline(sampleId: string) {
  const sample = SAMPLE_EMAILS.find((s) => s.id === sampleId)!;
  const rawBytes = new TextEncoder().encode(sample.rawEml);
  const emlSha256 = await sha256HexFromBytes(rawBytes);
  const parsed = parseEml(sample.rawEml);
  const headerAnalysis = analyzeHeaders(parsed);
  const attachments = await Promise.all(
    parsed.attachments.map(async (a) => ({
      ...a,
      sha256: await sha256HexFromBytes(a.bytes),
    }))
  );
  const iocAnalysis = analyzeIocs(parsed, attachments);
  const risk = computeRiskScore(headerAnalysis, iocAnalysis);

  return {
    input: {
      filename: sample.filename,
      sizeBytes: rawBytes.byteLength,
      emlSha256,
      parsed,
      headerAnalysis,
      iocAnalysis,
    },
    risk,
  };
}

describe("triageReport", () => {
  it("scores malicious samples as HIGH and legitimate baseline as LOW", async () => {
    const cred = await runFullPipeline("phish-cred-harvest");
    expect(cred.risk.verdict).toBe("HIGH");
    expect(cred.risk.score).toBeGreaterThanOrEqual(70);

    const invoice = await runFullPipeline("phish-invoice-attachment");
    expect(invoice.risk.verdict).toBe("HIGH");
    expect(invoice.risk.score).toBeGreaterThanOrEqual(70);

    const ceo = await runFullPipeline("phish-ceo-html-smuggling");
    expect(ceo.risk.verdict).toBe("HIGH");
    expect(ceo.risk.reasons.some((r) => r.category === "Attachments")).toBe(true);
    expect(
      ceo.risk.reasons.some((r) => r.description.includes("Negative clock skew"))
    ).toBe(true);

    const legit = await runFullPipeline("legit-ci-alert");
    expect(legit.risk.verdict).toBe("LOW");
    expect(legit.risk.score).toBe(0);
    expect(legit.risk.reasons).toHaveLength(0);
  });

  it("defangs URLs in Markdown report and includes EML SHA-256", async () => {
    const { input, risk } = await runFullPipeline("phish-cred-harvest");
    const md = buildMarkdownReport(input, risk);

    expect(md).toContain("# EML Triage Report");
    expect(md).toContain(input.emlSha256);
    expect(md).toContain("hxxp://198[.]51[.]100[.]88/auth/login");
    expect(md).not.toContain("http://198.51.100.88/auth/login");
  });

  it("serializes valid JSON report with defanged URLs and attachment hashes", async () => {
    const { input, risk } = await runFullPipeline("phish-invoice-attachment");
    const jsonText = buildJsonReport(input, risk);
    const parsedJson = JSON.parse(jsonText);

    expect(parsedJson.verdict.verdict).toBe("HIGH");
    expect(parsedJson.attachments[0].filename).toBe("invoice_8842.pdf.exe");
    expect(parsedJson.attachments[0].sha256).toMatch(/^[0-9a-f]{64}$/);
  });
});
