# EML Triage

Client-side `.eml` parser and phishing triage tool. Inspects email authentication headers, `Received` hop routing, URL/homograph spoofing, and attachment SHA-256 hashes directly in the browser without uploading files to a server.

## Features

- Parses RFC 5322 headers, RFC 2047 encoded subjects/names, and nested `multipart/*` bodies (`base64`, `quoted-printable`, `7bit`) in `src/lib/emlParser.ts`.
- Extracts `SPF`, `DKIM`, and `DMARC` results from `Authentication-Results` (with `Received-SPF` fallback), checks `Reply-To`, `Return-Path`, and display-name domain spoofing, and orders `Received` hops chronologically with inter-hop delays and negative clock-skew flags (`src/lib/headerAnalysis.ts`).
- Defangs extracted URLs (`hxxp://`, `[.]`) and flags anchor text vs. `href` mismatches, IP-literal hosts, Punycode (`xn--`), `@` userinfo tricks, and URL shorteners (`src/lib/iocAnalysis.ts`).
- Hashes the `.eml` file and each attachment with Web Crypto (`crypto.subtle.digest`) and flags double extensions (`.pdf.exe`), executables/scripts, and HTML/SVG attachments.
- Computes a rule-based `0-100` risk score with point breakdown and exports defanged Markdown reports, JSON IOCs, or print/PDF output (`src/lib/triageReport.ts`).

## Security design and limitations

| Area | Behavior | Limitation |
| :--- | :--- | :--- |
| Privacy | Runs in browser memory; CSP restricts `connect-src` to `'self'`. | No live DNS, WHOIS, or external threat-intel lookups. |
| HTML safety | HTML parts are never mounted into the DOM or rendered. | Does not follow redirects or detonate attachments. |
| Header trust | Flags clock skew and alignment mismatches. | Earlier `Received` headers can be forged by relays; trust only `Authentication-Results` added by your receiving mail gateway. |

## Development

```bash
npm install
npm test
npm run dev
npm run build
```

## Sample files

Sample `.eml` files in `samples/` (also available as one-click buttons in the UI):

- `samples/cred-phish.eml`: SPF softfail, DMARC fail, `Reply-To` mismatch, Punycode domain, and `href` spoofing.
- `samples/invoice-lure.eml`: `.pdf.exe` double-extension attachment.
- `samples/ceo-smuggling.eml`: Display-name spoofing, negative clock skew, URL shortener, `@` userinfo link, and `.html` attachment.
- `samples/clean-ci.eml`: Clean baseline with passing SPF, DKIM, and DMARC.

## License

MIT
