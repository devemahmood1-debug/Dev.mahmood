# Gitleaks allowlist review

This repository uses Gitleaks v8.30.1 for pull-request and full-history scans. The root `.gitleaksignore` contains only ten exact fingerprints reported by the `generic-api-key` rule in historical commits.

## Reviewed findings

| Location | Reason for false positive |
|---|---|
| `src/core/validation.ts` | Field-name strings for Ed25519, ML-DSA, X25519, and ML-KEM secret-key properties. These are schema keys used to identify sensitive fields, not key material. |
| `src/core/audit/audit-engine.ts` | Field-name strings used by audit redaction to identify secret-key properties. |
| `tests/fuzz.mjs` | Object properties reference runtime-generated key material from test fixtures; no static credential is embedded. |
| `src/core/selftest.ts` and generated `dist-lib` | A published RFC 6238 test vector and deliberately synthetic strings used to verify audit-detail redaction. |

## Allowlist policy

- Only exact Gitleaks fingerprints are ignored. No whole directories, file patterns, or generic-api-key rules are excluded.
- The fingerprints bind to the original commit, path, rule, and line. New findings or changed lines are not automatically ignored.
- The generated `dist-lib` duplicates are allowlisted only for their exact historical findings.
- Any future allowlist entry requires manual source review and a documented reason here.
- The Gitleaks job scans all fetched refs with `gitleaks git --log-opts="--all"`; it does not rely only on the pull-request diff range.

No real credential was identified in these ten reviewed findings. This conclusion applies only to the listed fingerprints and does not replace routine secret scanning or credential rotation when a real leak is found.
