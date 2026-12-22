# Security Policy

## Trust Model

SigilFIM is designed around a **Fail-Closed** trust model:
- The monitored directory and `baseline.json` are assumed to reside on a potentially untrusted host.
- **Private keys (`private.pem`) MUST NEVER be stored on the monitored host.** Keep the private key offline or on a dedicated admin workstation.
- Only the **public key (`public.pem`)** should be deployed to the host running integrity checks.

## Reporting a Vulnerability

If you discover a security vulnerability in SigilFIM, please **do not** open a public GitHub Issue. Instead, report it privately via GitHub Security Advisories or contact the maintainer directly.
