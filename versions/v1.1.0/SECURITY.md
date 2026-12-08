# Security Policy

## Authorized Use Only

NetMapper is designed strictly for **authorized network discovery, asset inventory, topology mapping, and defensive security exposure analysis**.
It enforces an explicit **Authorized Network Scope Gate** requiring every target IPv4 CIDR to be registered, confirmed, and audit-logged before discovery can begin.

## Prohibited Capabilities

NetMapper intentionally excludes:
- Stealth scanning or firewall/IDS evasion techniques
- Exploitation, payload delivery, or credential brute-forcing
- Unauthenticated or unlogged discovery triggers

## Reporting a Vulnerability

If you discover a security vulnerability in NetMapper (e.g., command injection, authentication bypass, scope-gate bypass, or XSS):
1. **Do not** open a public GitHub issue with exploit details.
2. Contact the maintainers privately via GitHub Security Advisories.
3. Include reproduction steps, affected component, and suggested remediation.
