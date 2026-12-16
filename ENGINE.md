# Verum engine

A briefing for whoever (person or AI) continues this project. Read it fully before changing code.

Verum is a black box recorder for AI agents that are allowed to act (pay invoices, send email, move funds). Every model call and every tool call becomes a receipt in a hash chain. Receipts are bound to the exact prompt and memory the model saw. Risky actions wait for the owner's passkey. Every period, receipts are rolled into a Merkle root, signed, and anchored on-chain. Any receipt can be verified and its decision replayed, with or without a suspect memory item.

The product claim is narrow on purpose: **a receipt proves what the agent saw and did, and who approved it. It does not prove the decision was right.** Keep marketing and UI copy inside that claim.

## Invariants (do not break these)

1. **The agent never holds the payment credential.** Only `execute()` in `src/gateway.ts` can pay. Agents reach tools only through the gateway (MCP server → `POST /api/tools/:name`). If you add a tool, its credential lives in the executor, never in the agent process.
2. **Receipts are append-only.** Nothing updates `entries.body` after insert. State changes (approved, executed, replayed) are new receipts that link to the old one.
3. **All hashes are SHA-256 over canonical JSON (RFC 8785, `src/canon.ts`).** Never hash `JSON.stringify` output directly. Key order must not change a hash.
4. **Low-entropy values are committed with a salt.** `args_hash = sha256(canon({salt, value}))`. The salt and the args are stored encrypted (AES-256-GCM, per-blob data key wrapped by `data/master.key`). Public hashes must not reveal account numbers or amounts.
5. **What the owner sees is what the owner signs.** The passkey challenge is `sha256(canon({approval_id, action_id, args_hash, nonce}))`. Challenges are single use and expire after 5 minutes. The executor re-checks `approval.args_hash == action.args_hash` and re-opens the commitment before paying.
6. **A sealed period is never rewritten.** `SealAnchor.anchorRoot` reverts on a second write for the same period. The sealer only seals periods that have closed.
7. **Shredding removes content, never hashes.** `shredBlob` deletes the wrapped data key; receipts still verify. This is how the right to erasure (UU PDP) coexists with an immutable log.

## How a payment flows

```
agent ──(Anthropic Messages API)──> /v1/messages  [proxy]
        records llm_call: snapshot_id, prompt_hash, model_id, params; indexes each tool_use by (session, name, hash(input))
agent ──(MCP tool call)──> mcp-server.ts ──> POST /api/tools/pay_invoice  [gateway]
        links to the llm_call that proposed these exact args (unlinked = critical)
        policy.ts → routine | high | critical, with reasons and flags
        records tool_call with args_hash (salted), args stored encrypted
        routine  → execute() → execution receipt
        high/critical → approval row (pending) → owner opens /app/#/approve/<id>
owner ──(WebAuthn passkey)──> /api/approvals/<id>/approve|reject
        records approval receipt (credential id, hash of the assertion) → execute() → execution receipt
sealer (every SEAL_PERIOD_SEC) → Merkle root of the closed period → ed25519 signature → SealAnchor.anchorRoot
```

Linking model call to tool call: MCP does not carry the model's `tool_use.id`, so the proxy indexes every proposed tool_use by `(session, bare tool name, sha256(canon(input)))`. The gateway looks the same key up. Claude Code names MCP tools `mcp__<server>__<tool>`; the index strips the prefix. The session comes from the `x-verum-session` header on model calls and `VERUM_SESSION` in the MCP server env. They must match.

Memory convention: agents give memory to the model as tagged blocks inside the prompt:
`<memory id="m3" source="email:finance@vendor.co.id" date="2026-12-11">…</memory>`. Tags make memory citable on the approval page and removable in a replay. Untagged context is still recorded and hashed, but cannot be ablated item by item.

## Receipt format (`src/recorder.ts`)

| field | meaning |
|---|---|
| `v`, `workspace` | format version, workspace name |
| `action_id`, `seq`, `ts` | id, position in the chain, unix ms |
| `kind` | `llm_call`, `tool_call`, `approval`, `execution`, `replay` |
| `session` | agent session id |
| `prev_hash` | `entry_hash` of the previous receipt (genesis: 64 zeros) |
| `memory_snapshot_id` | `snap_` + hash of the full model request; the request is stored encrypted under that id |
| `prompt_hash` | `hash({system, messages})` |
| `model_id`, `params` | model id from the response; temperature, max_tokens, etc. from the request |
| `tool_name`, `args_hash`, `args_ref` | tool, salted commitment, encrypted blob id (`args_<action_id>`) |
| `result_hash` | hash of the model response or the execution result |
| `risk_tier`, `reasons` | policy output, in plain language |
| `approval` | `{approval_id, decision, credential_id, assertion_hash}` on approval receipts |
| `links` | `llm_call`, `tool_call`, `approval`, `of` (replay target), `upstream` |
| `enclave_measurement` | always `null` for now, reserved for a TEE build |

`entry_hash = sha256(canon(entry))`. Stored next to the entry, never inside it.

Merkle tree (`src/merkle.ts`): leaf = `sha256(0x00 ‖ entry_hash)`, node = `sha256(0x01 ‖ left ‖ right)`, an odd node is promoted unchanged. Seal signature: ed25519 over `canon({v, workspace, period_start, period_sec, root, count, first_seq, last_seq})`.

## Policy (`policy.yaml`, `src/policy.ts`)

| key | default | rule |
|---|---|---|
| `high_amount` | 1000000 | amount **>=** this (rupiah) is high |
| `new_payee` | high | vendor has no payment in the ledger |
| `account_changed` | critical | account differs from the vendor record (or, with no record, from the last payment) |
| `unknown_sender_domain` | raise | the email memory that contains the account number came from a domain not on the vendor record |
| `unlinked_call` | critical | no recorded model call proposed these exact args |

The policy is re-read on every tool call. Editing it in the dashboard validates first.

## Files

| path | role |
|---|---|
| `src/canon.ts` | JCS canonical JSON, sha256, salted commitments |
| `src/store.ts` | SQLite (`node:sqlite`), encrypted blobs, master key, sealer key |
| `src/recorder.ts` | append-only chain, `verifyChain()` |
| `src/memory.ts` | parse and drop tagged memory |
| `src/policy.ts` | risk tiers |
| `src/gateway.ts` | tool gateway, approvals, challenges, executor (mock bank) |
| `src/proxy.ts` | Anthropic-compatible proxy (JSON and SSE), deterministic mock model, replay |
| `src/sealer.ts` | period sealing, ed25519, SealAnchor client (viem) |
| `src/verifier.ts` | end-to-end receipt check, Merkle proof for the browser |
| `src/server.ts` | HTTP: static site, dashboard API, WebAuthn (`@simplewebauthn/server`) |
| `src/mcp-server.ts` | stdio MCP server exposing `pay_invoice` |
| `src/demo-agent.ts` | the routine + fake-invoice scenario |
| `src/cli.ts` | verify, replay, chain, seal, shred, deploy-local |
| `contracts/contracts/SealAnchor.sol` | on-chain witness (Hardhat project, tests in `contracts/test`) |
| `web/` | landing page; `web/app/` dashboard (receipts, approvals, seals, payments, policy, passkey) |
| `test/engine.test.ts` | unit tests |
| `brand/` | statue renders (local FLUX), halftone script |

## HTTP API (server binds 127.0.0.1:5940)

| method + path | what |
|---|---|
| `POST /v1/messages` | proxy to Anthropic (`VERUM_UPSTREAM`), or to the mock for `model: verum-mock-*` |
| `POST /api/tools/:name` | gateway; header `x-verum-token` from `data/gateway.token` |
| `GET /api/entries`, `/api/entries/:id`, `/api/entries/:id/proof` | receipts, decrypted detail, proof bundle |
| `GET /api/verify/:id`, `GET /api/chain/verify` | checks |
| `POST /api/replay/:id` `{drop: ["m3"]}` | replay |
| `GET /api/approvals`, `/api/approvals/:id`; `POST …/options`, `…/approve`, `…/reject` | approvals with WebAuthn |
| `POST /api/passkey/register/options`, `…/verify` | passkey registration |
| `GET/PUT /api/policy`, `GET /api/seals`, `POST /api/seals/run`, `GET /api/ledger` | the rest |

## Run it

```bash
npm install
npm start                       # http://localhost:5940 (use localhost, not 127.0.0.1: passkeys need it)
npm run demo                    # routine invoice is paid, fake invoice is held as critical
npm test                        # 14 unit tests
cd contracts && npm install && npx hardhat test   # 5 contract tests
```

Local anchoring: `cd contracts && npx hardhat node`, then `npm run cli -- deploy-local`. `SEAL_PERIOD_SEC=60 npm start` makes seals show up within a minute.

With Claude instead of the mock: start the server with `ANTHROPIC_API_KEY` set, then `DEMO_MODEL=claude-opus-5-5 npm run demo`. To record Claude Code itself: `ANTHROPIC_BASE_URL=http://localhost:5940` and `claude mcp add verum -- node <repo>/src/mcp-server.ts`.

## Verified so far

- Demo: routine invoice auto-paid; the injected invoice is held as critical with three reasons; a passkey approval (Chrome virtual authenticator) executes it; the chain stays intact.
- Replay without the injected memory changes the destination account back to the vendor record. This is the "memory was injected, not a hallucination" proof.
- Receipt verification passes on the server (hash, link, commitment, Merkle, signature, on-chain root on a local Hardhat node) and in the browser (WebCrypto SHA-256 and Ed25519).
- Streaming (SSE) proxying and `mcp__`-prefixed tool names link correctly.

## Known gaps (honest list)

- **The bank is a mock.** `execute()` writes to a local ledger. No real bank or stablecoin transfer exists yet.
- **The dashboard has no login.** It is safe only on 127.0.0.1. Anything multi-user needs auth first.
- **Keys are files** (`data/master.key`, `data/sealer.key`, `data/gateway.token`, mode 600). Production needs a KMS and sealer key rotation wired to `SealAnchor.rotateSealer`.
- **Truncation of the open period is not detected until it is sealed.** Shorter periods reduce the window.
- **Replay covers the mock (exact) and Anthropic (similar).** Ollama/vLLM for exact replays of a real model is not built. Batch size and hardware must be recorded when it is.
- **Only one tool (`pay_invoice`).** A generic tool wrapper with per-tool policy is the next step.
- **Only Anthropic's API shape.** OpenAI-style proxies are not supported.
- **Robinhood Chain testnet is not deployed.** The contract and client are chain-agnostic (`ANCHOR_RPC_URL`, `SEAL_ANCHOR_ADDRESS`, `ANCHOR_PRIVATE_KEY`, `ANCHOR_CHAIN_ID`, or `RH_RPC_URL` + `DEPLOYER_KEY` for Hardhat). Check whether the chain supports the P-256 precompile (RIP-7212) before moving passkey checks on-chain.
- **The unknown-sender rule matches the account number as text** inside email memories. A smarter source attribution is possible.
- **No notifications** (Telegram or email) for pending approvals.
- **Shredding is exposed for args only** (`cli shred`). Prompt snapshots (`snap_…`) and responses (`resp_…`) need the same.

## Roadmap, in order

1. Generic tool wrapper and per-tool policy (email send, swaps).
2. Robinhood Chain testnet deploy of SealAnchor; public `/seals` page.
3. Ollama replay with recorded determinism settings.
4. Auth, multi-user, notifications.
5. Shadow mode with one real ops team for two weeks: agent proposes, human executes. If approvals exceed about 10 a day, the policy is too noisy.
6. Later: `AgentSpendGuard` (on-chain spend limits with session keys), TEE measurement in `enclave_measurement`.

## Legal notes (Indonesia, not legal advice)

- Memory holds personal data (UU PDP 27/2022): you are a processor. Keep retention and deletion; crypto-shredding is the deletion path.
- Do not hold user funds. Execution must go through the user's own bank or wallet, or it becomes a regulated payment service (BI).
- Domestic payments must be in rupiah (UU Mata Uang). Stablecoin only for foreign vendors or crypto-native use.
- No token. A token with buyback or burn promises can be read as a promise of returns.
