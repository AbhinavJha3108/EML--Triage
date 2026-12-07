import credPhishEml from "../../samples/cred-phish.eml?raw";
import invoiceLureEml from "../../samples/invoice-lure.eml?raw";
import ceoSmugglingEml from "../../samples/ceo-smuggling.eml?raw";
import cleanCiEml from "../../samples/clean-ci.eml?raw";

export interface SampleEmail {
  id: string;
  label: string;
  description: string;
  filename: string;
  rawEml: string;
}

export const SAMPLE_EMAILS: SampleEmail[] = [
  {
    id: "phish-cred-harvest",
    label: "Credential Phish",
    description:
      "SPF softfail, DMARC fail, Reply-To mismatch, Punycode domain, and href mismatch.",
    filename: "cred-phish.eml",
    rawEml: credPhishEml,
  },
  {
    id: "phish-invoice-attachment",
    label: "Double-Ext Attachment",
    description: "Vendor invoice lure carrying a .pdf.exe attachment.",
    filename: "invoice-lure.eml",
    rawEml: invoiceLureEml,
  },
  {
    id: "phish-ceo-html-smuggling",
    label: "CEO Spoof + Smuggling",
    description:
      "Display-name spoofing, negative clock skew, URL shortener, @ userinfo trick, and .html attachment.",
    filename: "ceo-smuggling.eml",
    rawEml: ceoSmugglingEml,
  },
  {
    id: "legit-ci-alert",
    label: "Clean Baseline",
    description: "Passing SPF, DKIM, and DMARC alignment with clean links.",
    filename: "clean-ci.eml",
    rawEml: cleanCiEml,
  },
];
