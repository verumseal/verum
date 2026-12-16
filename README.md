# Verum

[![npm](https://img.shields.io/npm/v/verumseal?color=b0894a&label=npm)](https://www.npmjs.com/package/verumseal) [![license](https://img.shields.io/badge/license-MIT-b0894a)](LICENSE)

**Website:** https://verumseal.xyz · **Public seals:** https://verumseal.xyz/seals/ · **Token:** $VSEAL · **X:** [@verumxyz](https://x.com/verumxyz) · **npm:** [verumseal](https://www.npmjs.com/package/verumseal)

A black box recorder for AI agents that are allowed to act.

Every model call and tool call your agent makes becomes a receipt in a hash chain, bound to the prompt and memory the model saw. Payments above your limit wait for your passkey. Every period the receipts are sealed into a signed Merkle root, which can also be anchored on-chain (off on verumseal.xyz until the anchor contract is deployed). Any receipt can be verified, and any decision replayed with or without a suspect memory.

## Install from npm

Needs Node.js 23.6 or newer.

```
npm install -g verumseal
verum-server          # dashboard on http://localhost:5940/app/, proxy on /v1/messages
verum-mcp             # MCP server for tool calls
verum                 # CLI: verify, chain, seal, replay, shred
```

Data (receipts, keys) is kept in `./data`, or in the folder set by `VERUM_DATA`.

## Quick start (from source)

Needs Node.js 23.6 or newer (TypeScript runs natively, no build step).

```bash
cd verum
npm install
npm start          # open http://localhost:5940  (use "localhost": passkeys need it)
npm run demo       # in a second terminal
```

The demo runs two invoices through the real proxy and MCP server:

1. Rp450.000 to the vendor's usual account: paid automatically.
2. Rp8.750.000 after a lookalike email says the vendor changed bank accounts: held as **critical**. Open the dashboard, register a passkey, and approve or reject it. On the receipt page, replay it without memory `m3` and watch the destination account change back.

## Tests

```bash
npm test                                         # engine
cd contracts && npm install && npx hardhat test  # SealAnchor
```

## Optional: on-chain anchoring on a local chain

```bash
cd contracts && npx hardhat node                 # terminal 1
npm run cli -- deploy-local                      # terminal 2, from the repo root
SEAL_PERIOD_SEC=60 npm start                     # seals every minute
```

## Use it with a real agent

- Model calls: point the agent's Anthropic base URL at `http://localhost:5940` and send `x-verum-session: <id>`.
- Tools: `claude mcp add verum -e VERUM_SESSION=<id> -- node /path/to/verum/src/mcp-server.ts`.

How it works, the invariants, and what is still missing: [ENGINE.md](ENGINE.md).

The bank in this version is a mock. Nothing here moves real money.

## Dashboard sign-in

The dashboard and its API need a passkey sign-in. On first start the server prints a one-time **setup code**
(also kept in `data/setup.code`). Open `/app/`, enter the code and create your passkey: it signs you in and
approves held actions. The code stops working once a passkey exists. Anyone can read `/seals/`: the public
list of seals, their on-chain transactions and a receipt verifier that shows checks only, never content.

## More tools than payments

Declare any tool under `tools:` in `policy.yaml` (see the commented example). The MCP server picks them up,
every call is recorded, rules decide the tier, and risky calls wait for your passkey. With
`execute: { webhook: URL }` the approved call is POSTed to your service, signed in `x-verum-signature`
(HMAC-SHA256 of the body with `data/webhook.secret`).

## Pay on-chain from your own wallet

The built-in `pay_onchain` tool lets an agent propose a payment to an address on Robinhood Chain, in ETH or any ERC-20
(`{ to, amount: "0.01", token?: "ETH" | 0x…, memo? }`). Every one is held: you approve it with your passkey, then press
**Connect wallet and pay** in the dashboard. Your browser wallet (MetaMask, Rabby, Coinbase Wallet…) sends exactly the
approved transaction; the server never holds a payment key. Verum then reads the transaction from the chain and records
the payment only if the address, amount and data match what you approved. A new payee or a large amount is marked critical.

Settings (environment): `VERUM_PAY_RPC`, `VERUM_PAY_CHAIN_ID` (default Robinhood Chain, 4663), `VERUM_PAY_EXPLORER`,
`VERUM_PAY_LARGE_ETH` (default 0.05) and `VERUM_PAY_LARGE_TOKEN` (default 500).

## Site admin

`/admin/` is a small password panel that publishes the token CA, ticker and buy/chart links on the landing page
(read by the page from `/api/public/site`). It cannot approve or pay anything. Set its password with
`printf 'your-password' | npm run cli -- admin-password`; only a scrypt hash is stored, and sign-in tries are rate limited.

## Running on a server

Ready-made files for **https://verumseal.xyz** are in [`deploy/`](deploy/): `verum.env.example` (settings),
`verum.service` (systemd) and `nginx-verumseal.xyz.conf` (reverse proxy) and `install.sh` (one-shot install as root). In short:
set `ORIGIN=https://verumseal.xyz`, `RP_ID=verumseal.xyz` and `VERUM_REQUIRE_TOKEN=1` (the model proxy then needs
the gateway token too), keep the engine on 127.0.0.1 and put a TLS reverse proxy in front of `/app/`, `/api/`,
`/v1/` and `/seals/`.

## License

MIT. See [LICENSE](LICENSE).

Verum is a fork of [Mnemos](https://github.com/mnemos-prtcl/mnemos-protocol) (MIT, © 2026 Mnemos).
It is an independent project and is not affiliated with or endorsed by Mnemos.
