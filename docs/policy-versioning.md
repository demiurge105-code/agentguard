# Policy versioning and fingerprints

AgentGuard stores a version and a deterministic fingerprint alongside each
persisted policy.

## Version 1

New policies are created with `policy_version = 1`. The version-1 fingerprint
is a lowercase SHA-256 hex digest over a canonical JSON representation of the
decision-relevant rules:

- maximum transaction amount;
- daily spending limit;
- normalized recipient allowlist, sorted before encoding;
- normalized chain identifier, including an explicit `null` when absent.

Decimal amounts are serialized as normalized fixed-point decimal strings.
Fingerprint generation does not use binary floating point or the active
`Decimal` context, so high-precision values cannot be rounded during
canonicalization.

The hash uses the domain separator
`agentguard.policy-rules.v1\0`. The versioned domain makes the fingerprint
format explicit and allows a future canonicalization format to use a new
domain without ambiguity.

Agent tokens, creation timestamps, and other operational metadata are not
included because they do not change policy evaluation decisions. Rotating an
agent token therefore does not change the policy version or fingerprint.

## Immutability and future updates

The current API creates policies but does not edit their decision rules.
Consequently, newly created policies start at version 1 and remain at version 1.
When policy editing is introduced, every accepted rules change must atomically
increment the version and recompute the fingerprint. Existing active
authorizations must be invalidated or remain bound to their original immutable
policy snapshot according to the authorization lifecycle contract.

## Existing databases

On startup, legacy policy rows are backfilled as version 1. The schema
migration and fingerprint backfill run in the existing SQLite initialization
transaction. Policy values are parsed and validated by the same `Policy`
model used by the application. If a legacy row cannot be interpreted as a
valid policy, initialization fails rather than assigning it a fingerprint for
invalid rules.

The migration does not rewrite policy limits, recipient lists, agent tokens,
or reservation records.

## Security properties and limitations

The fingerprint detects an inconsistency between stored policy rules and
their stored fingerprint when AgentGuard loads the policy. It provides a
stable identifier for a particular set of rules and is suitable for binding
future signed permits to a policy version.

It is **not** an authenticity mechanism. An attacker who can modify the SQLite
database can also replace the fingerprint. Do not treat this hash as a
signature, MAC, tamper-proof audit log, or protection against an attacker with
database write access. Future signer authorization must independently verify
a cryptographically signed permit and its exact policy version and fingerprint.
