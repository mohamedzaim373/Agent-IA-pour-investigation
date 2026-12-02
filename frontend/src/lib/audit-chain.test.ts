import { describe, expect, it } from "vitest";
import type { RawChainRow } from "@/types/api";
import { GENESIS_HASH, canonicalEntry, sha256HexSync, verifyChain } from "./audit-chain";
import fixture from "./__fixtures__/audit-chain.json";

// Journal produit par gateway/audit.py (Python) : le navigateur doit retrouver exactement les mêmes empreintes.
const chain = fixture as RawChainRow[];

describe("vérification locale du journal d'audit", () => {
  it("implémente SHA-256 (vecteurs de test FIPS 180-2)", () => {
    expect(sha256HexSync("")).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(sha256HexSync("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(sha256HexSync("é✔")).toHaveLength(64);
  });

  it("produit le JSON canonique de Python (clés triées, flottants « 3.0 », UTF-8)", () => {
    const row = chain[1]!;
    const json = canonicalEntry(row);
    expect(json.startsWith('{"actor":"agent","decision":"allow","details_json"')).toBe(true);
    expect(json).toContain('"duration_ms":3.0');
    expect(canonicalEntry(chain[0]!)).toContain("café, élève");
  });

  it("valide une chaîne intègre produite par le serveur", async () => {
    const res = await verifyChain(chain);
    expect(res.valid).toBe(true);
    expect(res.checked).toBe(chain.length);
    expect(res.head_hash).toBe(chain[chain.length - 1]!.entry_hash);
    expect(chain[0]!.prev_hash).toBe(GENESIS_HASH);
  });

  it("détecte une modification, une suppression et un recalcul d'empreinte", async () => {
    const modified = chain.map((r) => ({ ...r }));
    modified[2]!.decision = "deny";
    expect((await verifyChain(modified)).broken_at_seq).toBe(3);

    const deleted = chain.filter((r) => r.seq !== 2);
    const del = await verifyChain(deleted);
    expect(del.valid).toBe(false);
    expect(del.errors.some((e) => e.includes("seq 3"))).toBe(true);

    const rehashed = chain.map((r) => ({ ...r }));
    rehashed[1]!.reason = "falsifié";
    rehashed[1]!.entry_hash = sha256HexSync(canonicalEntry(rehashed[1]!));
    const re = await verifyChain(rehashed);
    expect(re.broken_at_seq).toBe(3);
    expect(re.errors[0]).toContain("lien rompu");
  });
});
