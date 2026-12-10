# Security policy

agent-guard is a security tool, so reports are taken seriously.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: https://github.com/nirholas/agent-guard/security/advisories/new

Please include the version, a minimal reproduction, and the impact you see. You will get an acknowledgement within 72 hours and a fix or a written assessment within 14 days. Please do not open a public issue for a vulnerability before a fix ships.

## Scope

In scope: authentication bypass of the client or admin token, a way to read vault contents or secrets from logs or responses, audit-log tampering that `audit verify` does not detect, request smuggling through the proxy, kill-switch bypass, and any path that makes the guard bind beyond loopback without opt-in.

Out of scope: injections that evade the pattern scanner (they are expected, see [the threat model](docs/threat-model.md)), and attacks that need the vault passphrase or local shell access to the guard's user.

New scanner rules and bypass examples are welcome as normal pull requests or issues.

## Supported versions

The latest minor release receives fixes.

<!-- pq-crypto:start -->
## Cryptography and post-quantum readiness

Reviewed 2026-12-10 against NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), NIST IR 8547 and NSA CNSA 2.0.

| Area | What this repository uses | Quantum status |
|---|---|---|
| Transport (Node.js) | TLS comes from the OpenSSL bundled with Node. `engines.node` is `^22.20.0 \|\| >=24.5.0`. | Node 22.20+ and 24.5+ bundle OpenSSL 3.5, which offers the hybrid X25519MLKEM768 key exchange (X25519 plus ML-KEM-768, FIPS 203) by default. Node 18 and 20 are end of life and bundle OpenSSL 3.0, which cannot negotiate it. |
| Keys and signatures | A scan with three.ws `pq-scan` finds no key exchange, signature or wallet key code in this repository. | Nothing to migrate beyond the transport above. |

Dates that apply: NIST IR 8547 (final, October 2026) deprecates quantum-vulnerable signatures and key establishment (RSA, ECDSA, EdDSA, ECDH) after 2030 and disallows them after 2035, and disallows 112-bit symmetric ciphers in 2030. CNSA 2.0 requires quantum-resistant algorithms in new US National Security System acquisitions from 2027-01-01. AES-256 and SHA-256 or stronger keep their security margin against quantum search.

Report a weakness in this section the same way as any other vulnerability. To re-run the scan: `node scripts/pq-scan.mjs <path-to-this-repo>` from [nirholas/three.ws](https://github.com/nirholas/three.ws).
<!-- pq-crypto:end -->
