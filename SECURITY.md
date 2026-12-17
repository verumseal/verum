# Security policy

Verum records what AI agents do and asks for a passkey before high-risk actions, so security reports are welcome.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on
https://github.com/verumseal/verum/security/advisories/new

Do not open a public issue for a security problem. Include what you found, how to reproduce it, and the version or
commit you tested. We will acknowledge the report, work on a fix, and credit you in the advisory if you wish.

## Scope

- The engine in `src/` (proxy, receipts, approvals, seals, verification, MCP server)
- The dashboard and pages in `web/`
- The npm package `verumseal`

Out of scope: social engineering, denial of service by volume, and findings that need a compromised owner device.
