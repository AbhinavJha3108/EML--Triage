import { describe, expect, it } from "vitest";
import { sha256HexFromBytes, sha256HexFromText } from "../hash";

describe("hash utilities", () => {
  it("computes the standard NIST SHA-256 vector for 'abc'", async () => {
    const hash = await sha256HexFromText("abc");
    expect(hash).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
  });

  it("computes the SHA-256 vector for empty input", async () => {
    const hash = await sha256HexFromBytes(new Uint8Array(0));
    expect(hash).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
  });

  it("produces different hashes when one byte changes", async () => {
    const h1 = await sha256HexFromText("attachment-payload-1");
    const h2 = await sha256HexFromText("attachment-payload-2");
    expect(h1).not.toBe(h2);
  });
});
