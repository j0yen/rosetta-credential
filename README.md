# rosetta-credential — sign an ethical verdict as a Verifiable Credential

Wrap an `ousia-guard` ethical verdict in a W3C Verifiable Credential, signed with Ed25519, so a third party can confirm the clearance without trusting the machine that issued it.

## Why it exists

`ousia-guard` decides whether an automated action clears an ethical bar, and prints the verdict. But a verdict that leaves the issuing machine is just a string — a collaborator or a downstream agent has no way to tell a real clearance from a fabricated one without re-running the guard. A signature fixes that: a credential carrying a cryptographic proof is self-contained. You verify the math, not the issuer.

The key is deliberately not a new one. `rosetta-credential` signs with the same Ed25519 identity `inoculate-signet` already uses, so an ethical clearance is tied to the same provenance identity as the rest of this machine's signed output — one key, one identity, auditable across everything.

## Install

```sh
git clone https://github.com/j0yen/rosetta-credential.git
cd rosetta-credential
cargo build --release
install -Dm755 target/release/rosetta-credential ~/.local/bin/rosetta-credential
```

Requires rustc ≥ 1.85.

## Quickstart

```sh
# Issue a signed credential from a verdict JSON (prints JSON-LD to stdout)
rosetta-credential issue --verdict verdict.json > clearance.jsonld

# Optionally embed a PROV-O provenance object built by rosetta-prov
rosetta-credential issue --verdict verdict.json --prov prov.json > clearance.jsonld

# Verify the signature — exits 0 if valid, 1 if tampered or unsigned
rosetta-credential verify --credential clearance.jsonld

# Inspect subject + proof metadata without verifying (exits 0 even on a bad signature)
rosetta-credential inspect --credential clearance.jsonld
```

`verify` on a clean credential prints `✓ signature valid` with the issuer key id. Flip a single byte of the subject — say `deny` to `allow` — and it exits 1 with a signature-mismatch diagnostic. A credential with no `proof` is rejected as unsigned, not treated as a pass.

## What's in the credential

The issued document is a W3C VC Data Model JSON-LD object. Its `credentialSubject` carries the verdict, the `rulesFired` list, and an embedded PROV-O provenance object. The `proof` is an Ed25519 signature over a canonical form of the credential, and it records the canonicalization method explicitly (`rosetta-v1-sorted-json` — sorted-key JSON serialization). Verification re-canonicalizes and checks the signature offline; no network, no DID resolution.

## The signing key

The key is read from `signing.key` under the inoculate key directory — `~/.config/inoculate/` by default, overridable with `ROSETTA_KEY_PATH`. `rosetta-credential` reuses `inoculate-signet`'s keypair; it does not generate a parallel key. The credential's `verificationMethod` and `issuer` are the derived key id, and issuance refuses to proceed if the loaded key doesn't match.

## Scope

Offline issuance, verification, and inspection — that's the whole surface. Out of scope, by design: full RDFC-1.0 RDF dataset canonicalization (v1 uses sorted-key JSON), DID resolution or registry lookup, revocation / status lists, and key rotation. There is no HTTP API; serving is `rosetta-serve`'s job.

## Where it fits

Part of the **rosetta** family — portable, standards-based exports of `ousia-guard`'s ethical decisions so they can travel off this machine:

- **rosetta-prov** — a verdict → a W3C PROV-O provenance graph (Turtle / JSON-LD)
- **rosetta-shacl** — the four guard rules → W3C SHACL shapes + a `sh:ValidationReport` validator
- **rosetta-credential** (this) — a verdict → a signed W3C Verifiable Credential
- **rosetta-serve** — the joined RDF lattice → dereferenceable IRIs and a SPARQL endpoint

The natural pipeline: `rosetta-prov` builds the provenance, `rosetta-credential` signs the clearance with that provenance embedded, and `rosetta-serve` makes the result queryable.

## Status

v0.1. The eight acceptance tests (`tests/acceptance_ac*.rs`) cover issue, verify, tamper-detection, key reuse, inspection, the recorded canonicalization method, and clean handling of unsigned input.

## License

MIT OR Apache-2.0 at your option. Copyright (c) 2026 Joe Yen.
