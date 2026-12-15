# Classification and Accreditation Notice

## Not approved for classified information

Neuralis Shield, the integrity engine, and the optional `pq/` extension have not been evaluated, accredited, authorized, or certified for processing classified information at any level, including TOP SECRET. Do not place classified information, keys, metadata, or operational details in this repository, its dashboard, its logs, its demo, or its test fixtures.

NIST FIPS 203/204/205 specify algorithms. Naming an implementation after a FIPS algorithm does not make the implementation a FIPS 140-3 validated cryptographic module, nor does it accredit the host, application, network, key-management process, or system boundary. The PQ extension is implemented in JavaScript and uses a third-party package; it has not received independent cryptographic review or formal verification.

## Approval is a system-level decision

TOP SECRET approval cannot be granted by this code change or by an application README. It must come from the designated government security authority for the specific system and environment. That authority determines applicable CNSS/NSA/NIST requirements, approved cryptographic modules and parameter sets, hosting and boundary controls, personnel access, auditing, incident response, and operational authorization.

Before any classified deployment is considered, the responsible authority would need to assess at least:

- The applicable classification guide, system categorization, accreditation boundary, and authorization process.
- A currently approved and validated cryptographic module, its certificate, configuration, and approved operating mode.
- The permitted PQ algorithm parameter sets and transport protocol profile for that system; do not assume ML-KEM-768 or ML-DSA-65 is an approved national-security profile.
- Hardware-backed key generation, storage, access control, rotation, revocation, backup, destruction, and recovery.
- Secure boot and host hardening, dependency provenance, signed builds, reproducible build controls, vulnerability response, and change management.
- Authenticated transport, peer identity provisioning, audit-log protection, monitoring, recovery procedures, and independent testing of the complete system.

## Public references

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NSA Post-Quantum Cybersecurity Resources](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/)
- [NIST Cryptographic Module Validation Program](https://csrc.nist.gov/projects/cryptographic-module-validation-program)