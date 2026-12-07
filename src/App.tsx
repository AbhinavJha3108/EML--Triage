import { useRef, useState } from "react";
import { SAMPLE_EMAILS, type SampleEmail } from "./data/samples";
import { parseEml, type EmailAttachment, type ParsedEmail } from "./lib/emlParser";
import { sha256HexFromBytes } from "./lib/hash";
import {
  analyzeHeaders,
  type AuthVerdict,
  type HeaderAnalysisResult,
} from "./lib/headerAnalysis";
import {
  analyzeIocs,
  type IocAnalysisResult,
  type RiskLevel,
} from "./lib/iocAnalysis";
import {
  buildJsonReport,
  buildMarkdownReport,
  computeRiskScore,
  type OverallVerdict,
  type RiskScoreResult,
} from "./lib/triageReport";

const MAX_EML_BYTES = 25 * 1024 * 1024;

interface HashedAttachment extends EmailAttachment {
  sha256: string;
}

interface LoadedAnalysis {
  filename: string;
  sizeBytes: number;
  emlSha256: string;
  parsed: ParsedEmail;
  headerAnalysis: HeaderAnalysisResult;
  iocAnalysis: IocAnalysisResult;
  risk: RiskScoreResult;
  attachments: HashedAttachment[];
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function verdictPillClass(verdict: AuthVerdict): string {
  if (verdict === "pass" || verdict === "bestguesspass") return "pill ok";
  if (verdict === "fail") return "pill danger";
  if (
    verdict === "softfail" ||
    verdict === "none" ||
    verdict === "temperror" ||
    verdict === "permerror"
  ) {
    return "pill warn";
  }
  return "pill muted";
}

function overallVerdictClass(verdict: OverallVerdict): string {
  if (verdict === "HIGH") return "pill danger";
  if (verdict === "MEDIUM") return "pill warn";
  return "pill ok";
}

function riskPillClass(risk: RiskLevel): string {
  if (risk === "high") return "pill danger";
  if (risk === "medium") return "pill warn";
  if (risk === "info") return "pill";
  return "pill ok";
}

function formatDelay(seconds: number | null): string {
  if (seconds === null) return "—";
  if (seconds < 0) return `${seconds}s (skew)`;
  if (seconds < 60) return `+${seconds}s`;
  const mins = Math.floor(seconds / 60);
  const rem = seconds % 60;
  return `+${mins}m ${rem}s`;
}

export function App() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [analysis, setAnalysis] = useState<LoadedAnalysis | null>(null);
  const [bodyTab, setBodyTab] = useState<"text" | "html">("text");
  const [headerFilter, setHeaderFilter] = useState("");
  const [copiedMd, setCopiedMd] = useState(false);

  async function processRawEml(
    filename: string,
    rawBytes: Uint8Array
  ): Promise<void> {
    setError(null);
    setCopiedMd(false);
    if (rawBytes.byteLength === 0) {
      setError("The selected file is empty.");
      return;
    }
    if (rawBytes.byteLength > MAX_EML_BYTES) {
      setError(
        `File exceeds the 25 MB limit (${formatBytes(rawBytes.byteLength)}).`
      );
      return;
    }

    setLoading(true);
    try {
      const rawText = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
      const emlSha256 = await sha256HexFromBytes(rawBytes);
      const parsed = parseEml(rawText);
      const headerAnalysis = analyzeHeaders(parsed);

      const attachments: HashedAttachment[] = await Promise.all(
        parsed.attachments.map(async (att) => ({
          ...att,
          sha256: await sha256HexFromBytes(att.bytes),
        }))
      );

      const iocAnalysis = analyzeIocs(parsed, attachments);
      const risk = computeRiskScore(headerAnalysis, iocAnalysis);

      setAnalysis({
        filename,
        sizeBytes: rawBytes.byteLength,
        emlSha256,
        parsed,
        headerAnalysis,
        iocAnalysis,
        risk,
        attachments,
      });
      setBodyTab(parsed.textBody ? "text" : "html");
      setHeaderFilter("");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to parse the .eml file."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleFile(file: File | undefined): Promise<void> {
    if (!file) return;
    if (file.size > MAX_EML_BYTES) {
      setError(
        `File exceeds the 25 MB limit (${formatBytes(file.size)}).`
      );
      return;
    }
    const buf = await file.arrayBuffer();
    await processRawEml(file.name, new Uint8Array(buf));
  }

  async function loadSample(sample: SampleEmail): Promise<void> {
    const bytes = new TextEncoder().encode(sample.rawEml);
    await processRawEml(sample.filename, bytes);
  }

  async function handleCopyMarkdown(): Promise<void> {
    if (!analysis) return;
    const md = buildMarkdownReport(analysis, analysis.risk);
    await navigator.clipboard.writeText(md);
    setCopiedMd(true);
    setTimeout(() => setCopiedMd(false), 2500);
  }

  function handleDownloadJson(): void {
    if (!analysis) return;
    const json = buildJsonReport(analysis, analysis.risk);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${analysis.filename.replace(/\.eml$/i, "")}-triage.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const filteredHeaders =
    analysis?.parsed.headers.filter((h) => {
      if (!headerFilter.trim()) return true;
      const q = headerFilter.toLowerCase();
      return h.lowerName.includes(q) || h.value.toLowerCase().includes(q);
    }) ?? [];

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>EML Triage</h1>
          <p>
            Local .eml parser and phishing analyzer. Files stay in browser
            memory; HTML is never rendered.
          </p>
        </div>
      </header>

      <section className="panel no-print">
        <div
          className={`dropzone${dragging ? " dragging" : ""}`}
          role="button"
          tabIndex={0}
          onClick={() => fileInputRef.current?.click()}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            void handleFile(e.dataTransfer.files[0]);
          }}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".eml,.txt,message/rfc822"
            hidden
            onChange={(e) => {
              void handleFile(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
          <strong>
            {loading ? "Parsing..." : "Drop an .eml file here or click to open"}
          </strong>
          <p>Max 25 MB</p>
        </div>

        <div className="samples-row">
          <span className="samples-label">Samples:</span>
          {SAMPLE_EMAILS.map((sample) => (
            <button
              key={sample.id}
              type="button"
              className="btn"
              title={sample.description}
              onClick={() => void loadSample(sample)}
            >
              {sample.label}
            </button>
          ))}
        </div>

        {error && <div className="error-box">{error}</div>}
      </section>

      {analysis && (
        <>
          {analysis.parsed.warnings.length > 0 && (
            <div className="warn-box">
              <strong>Parser warnings:</strong>
              <ul>
                {analysis.parsed.warnings.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
            </div>
          )}

          <section className={`panel verdict-panel ${analysis.risk.verdict}`}>
            <div>
              <div className="verdict-score">
                <span className="verdict-number">{analysis.risk.score}/100</span>
                <span className={overallVerdictClass(analysis.risk.verdict)}>
                  {analysis.risk.verdict}
                </span>
              </div>
              {analysis.risk.reasons.length === 0 ? (
                <p className="empty-state" style={{ margin: "8px 0 0" }}>
                  No heuristics triggered.
                </p>
              ) : (
                <ul className="reason-list">
                  {analysis.risk.reasons.map((r, idx) => (
                    <li key={idx}>
                      <span className="pill warn">+{r.points}</span>
                      <span className="mono">[{r.category}]</span>
                      <span>{r.description}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="export-actions no-print">
              <button
                type="button"
                className="btn primary"
                onClick={() => void handleCopyMarkdown()}
              >
                {copiedMd ? "Copied!" : "Copy Markdown"}
              </button>
              <button
                type="button"
                className="btn"
                onClick={handleDownloadJson}
              >
                Export JSON
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => window.print()}
              >
                Print / PDF
              </button>
            </div>
          </section>

          <section className="panel">
            <h2 className="panel-title">
              <span>Envelope</span>
              <span className="mono">{formatBytes(analysis.sizeBytes)}</span>
            </h2>
            <div className="kv-grid">
              <div className="kv-key">File</div>
              <div className="kv-val mono">{analysis.filename}</div>

              <div className="kv-key">SHA-256</div>
              <div className="kv-val mono">{analysis.emlSha256}</div>

              <div className="kv-key">Subject</div>
              <div className="kv-val">{analysis.parsed.subject || "(none)"}</div>

              <div className="kv-key">From</div>
              <div className="kv-val mono">{analysis.parsed.from || "(none)"}</div>

              <div className="kv-key">Reply-To</div>
              <div className="kv-val mono">
                {analysis.parsed.replyTo || "(not set)"}
              </div>

              <div className="kv-key">Return-Path</div>
              <div className="kv-val mono">
                {analysis.parsed.returnPath || "(not set)"}
              </div>

              <div className="kv-key">To</div>
              <div className="kv-val mono">{analysis.parsed.to || "(none)"}</div>

              <div className="kv-key">Date</div>
              <div className="kv-val">{analysis.parsed.date || "(none)"}</div>

              <div className="kv-key">Message-ID</div>
              <div className="kv-val mono">
                {analysis.parsed.messageId || "(none)"}
              </div>
            </div>
          </section>

          <section className="panel">
            <h2 className="panel-title">
              <span>Authentication &amp; Sender Alignment</span>
            </h2>

            <div className="auth-grid">
              {(["spf", "dkim", "dmarc"] as const).map((mech) => {
                const check = analysis.headerAnalysis[mech];
                return (
                  <div className="auth-card" key={mech}>
                    <div className="auth-card-top">
                      <span className="auth-card-label">{mech.toUpperCase()}</span>
                      <span className={verdictPillClass(check.verdict)}>
                        {check.verdict.toUpperCase()}
                      </span>
                    </div>
                    <div className="auth-card-detail mono">
                      {check.detail || check.sourceHeader || "No details"}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="kv-grid">
              <div className="kv-key">From Domain</div>
              <div className="kv-val mono">
                {analysis.headerAnalysis.alignment.fromDomain || "(none)"}
              </div>

              <div className="kv-key">Reply-To</div>
              <div className="kv-val">
                {analysis.headerAnalysis.alignment.replyToMismatch ? (
                  <span className="pill danger">
                    MISMATCH ({analysis.headerAnalysis.alignment.replyToDomain})
                  </span>
                ) : (
                  <span className="pill ok">Aligned</span>
                )}
              </div>

              <div className="kv-key">Return-Path</div>
              <div className="kv-val">
                {analysis.headerAnalysis.alignment.returnPathMismatch ? (
                  <span className="pill warn">
                    DIFFERS ({analysis.headerAnalysis.alignment.returnPathDomain})
                  </span>
                ) : (
                  <span className="pill ok">Aligned</span>
                )}
              </div>
            </div>

            {analysis.headerAnalysis.findings.length > 0 && (
              <div className="findings-list">
                {analysis.headerAnalysis.findings.map((f, idx) => (
                  <div className={`finding-item ${f.severity}`} key={idx}>
                    <div className="finding-title">
                      [{f.severity.toUpperCase()}] {f.title}
                    </div>
                    <div className="finding-detail">{f.detail}</div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="panel">
            <h2 className="panel-title">
              <span>URLs ({analysis.iocAnalysis.urls.length})</span>
            </h2>
            {analysis.iocAnalysis.urls.length === 0 ? (
              <p className="empty-state">No HTTP/HTTPS URLs found.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Risk</th>
                      <th>Defanged URL</th>
                      <th>Source</th>
                      <th>Indicators</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.iocAnalysis.urls.map((u, idx) => (
                      <tr key={`${u.rawUrl}-${idx}`}>
                        <td>
                          <span className={riskPillClass(u.risk)}>
                            {u.risk.toUpperCase()}
                          </span>
                        </td>
                        <td>
                          <div className="mono" style={{ wordBreak: "break-all" }}>
                            {u.defangedUrl}
                          </div>
                          {u.anchorText && (
                            <div className="url-sub">
                              Text: <span className="mono">{u.anchorText}</span>
                            </div>
                          )}
                        </td>
                        <td className="mono">{u.source}</td>
                        <td>
                          {u.flags.length === 0 ? (
                            <span className="pill ok">None</span>
                          ) : (
                            <div className="flag-badges">
                              {u.flags.map((flag, fIdx) => (
                                <span
                                  key={`${flag.code}-${fIdx}`}
                                  className={riskPillClass(flag.severity)}
                                  title={flag.message}
                                >
                                  {flag.code}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel">
            <h2 className="panel-title">
              <span>Attachments ({analysis.iocAnalysis.attachments.length})</span>
            </h2>
            {analysis.iocAnalysis.attachments.length === 0 ? (
              <p className="empty-state">No attachments.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Risk</th>
                      <th>Filename</th>
                      <th>Type / Size</th>
                      <th>Flags</th>
                      <th>SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.iocAnalysis.attachments.map((att, idx) => (
                      <tr key={`${att.filename}-${idx}`}>
                        <td>
                          <span className={riskPillClass(att.risk)}>
                            {att.risk.toUpperCase()}
                          </span>
                        </td>
                        <td className="mono">{att.filename}</td>
                        <td className="mono">
                          {att.contentType}
                          <div className="url-sub">
                            {formatBytes(att.sizeBytes)}
                          </div>
                        </td>
                        <td>
                          {att.flags.length === 0 ? (
                            <span className="pill ok">None</span>
                          ) : (
                            <div className="flag-badges">
                              {att.flags.map((flag, fIdx) => (
                                <span
                                  key={`${flag.code}-${fIdx}`}
                                  className={riskPillClass(flag.severity)}
                                  title={flag.message}
                                >
                                  {flag.code}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="mono" style={{ wordBreak: "break-all" }}>
                          {att.sha256}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel">
            <h2 className="panel-title">
              <span>Routing Hops ({analysis.headerAnalysis.hops.length})</span>
            </h2>
            {analysis.headerAnalysis.hops.length === 0 ? (
              <p className="empty-state">No Received headers found.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Hop</th>
                      <th>From</th>
                      <th>IP</th>
                      <th>By</th>
                      <th>Proto</th>
                      <th>UTC Time</th>
                      <th>Delay</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.headerAnalysis.hops.map((hop) => (
                      <tr key={hop.hopNumber}>
                        <td className="mono">#{hop.hopNumber}</td>
                        <td className="mono">{hop.fromHost}</td>
                        <td className="mono">{hop.ip || "—"}</td>
                        <td className="mono">{hop.byHost}</td>
                        <td className="mono">{hop.protocol || "—"}</td>
                        <td className="mono">
                          {hop.timestampIso || hop.timestampRaw || "—"}
                        </td>
                        <td className="mono">
                          {hop.anomaly ? (
                            <span className="pill warn" title={hop.anomaly}>
                              {formatDelay(hop.delaySeconds)}
                            </span>
                          ) : (
                            formatDelay(hop.delaySeconds)
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel">
            <h2 className="panel-title">
              <span>Message Body</span>
            </h2>
            <div className="tabs no-print">
              <button
                type="button"
                className={`btn${bodyTab === "text" ? " active" : ""}`}
                onClick={() => setBodyTab("text")}
              >
                Plain Text
              </button>
              <button
                type="button"
                className={`btn${bodyTab === "html" ? " active" : ""}`}
                onClick={() => setBodyTab("html")}
              >
                HTML Source
              </button>
            </div>
            <pre className="code-view">
              {bodyTab === "text"
                ? analysis.parsed.textBody || "(empty)"
                : analysis.parsed.htmlBody || "(empty)"}
            </pre>
          </section>

          <section className="panel">
            <h2 className="panel-title">
              <span>Headers ({filteredHeaders.length})</span>
              <input
                className="header-filter no-print"
                type="search"
                placeholder="Filter..."
                value={headerFilter}
                onChange={(e) => setHeaderFilter(e.target.value)}
              />
            </h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th style={{ width: "220px" }}>Header</th>
                    <th>Value</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredHeaders.map((h, idx) => (
                    <tr key={`${h.lowerName}-${idx}`}>
                      <td className="mono">{h.name}</td>
                      <td className="mono" style={{ wordBreak: "break-word" }}>
                        {h.value}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

    </div>
  );
}

export default App;
