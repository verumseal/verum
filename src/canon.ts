// Canonical JSON (RFC 8785 / JCS) and hashing helpers.
// Every hash in Verum is sha256 over the canonical form, so key order never changes a hash.
import { createHash, randomBytes } from "node:crypto";

export function canon(v: unknown): string {
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("JCS: non-finite number");
    return JSON.stringify(v); // ES number serialization is what JCS specifies
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "bigint") throw new Error("JCS: bigint not allowed, use a string");
  if (Array.isArray(v)) return "[" + v.map((x) => canon(x === undefined ? null : x)).join(",") + "]";
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    // JCS sorts by UTF-16 code units, which is what the default JS sort does
    const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
  }
  throw new Error("JCS: unsupported type " + typeof v);
}

export const sha256 = (data: string | Uint8Array): string => createHash("sha256").update(data).digest("hex");
export const hashJson = (v: unknown): string => sha256(canon(v));
export const salt = (): string => randomBytes(16).toString("hex");

// Commitment: hiding a low-entropy value (an amount, an account number) behind a random salt,
// so the public hash cannot be brute forced.
export const commit = (value: unknown, s: string): string => hashJson({ salt: s, value });
