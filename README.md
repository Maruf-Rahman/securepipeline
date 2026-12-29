# SecurePipeline

**Evidence-first release gates for defensive DevSecOps.**

SecurePipeline v0.1 is a deterministic, dependency-free Python evaluator of normalized security gate evidence. It demonstrates how teams can define explicit release policy and fail closed when required evidence is missing, skipped, or failed.

> This is a reference implementation and an executable synthetic demo. It does not run a security scanner, deploy software, attest provenance, or enforce branch protection. A passing fixture is not proof that any real artifact is secure.

## Quick start

Requires Python 3.10 or newer; no installation or network access is required.

```bash
python3 securepipeline.py --policy examples/policy.json --evidence examples/pass.json
python3 securepipeline.py --policy examples/policy.json --evidence examples/fail.json
python3 -m unittest discover -s tests -v
```

The first command passes. The second intentionally exits nonzero and identifies rejected controls. Add `--format json` for machine-readable results.

| Exit code | Meaning |
|---|---|
| 0 | All explicitly configured checks pass |
| 1 | Valid evidence violates policy |
| 2 | Input is invalid, missing, or unreadable |

## Evidence contract

- Policy version 1 requires a nonempty list of gate names and explicit `critical` and `high` finding limits.
- Each required gate has one status: `pass`, `fail`, `skipped`, or `error`, and a nonempty reference to its actual evidence.
- Missing gates are failures; skipped and errored gates fail closed.
- All five finding-count fields must be supplied as nonnegative integers. Limits are inclusive.
- The artifact value is a caller-supplied identifier; the evaluator does not authenticate the identifier or the references.

The example references are marked `fixture:` and counts are synthetic. Do not invent successful gate results. The trusted CI pipeline should produce normalized evidence directly from approved scanner adapters and retain the original signed or authenticated reports.

## CI/CD adoption pattern

1. Build a repeatable test and security-scan workflow with minimum permissions.
2. Bind evidence to the exact commit and artifact digest. Preserve authenticated scan outputs.
3. Map trusted scanner reports to the evidence schema; reject missing reports.
4. Run the evaluator in a protected deployment decision job.
5. Require independent code review and separately verify provenance, release approvals, and deployment conditions.

The included GitHub Actions CI runs local tests and verifies both sample outcomes. The reusable workflow is a **fixture-only** example and expects the evaluator and fixtures in the caller checkout. It does not deploy or accept secrets. Update pinned dependencies as appropriate through reviewed changes. Production integrations need a separate threat model, actual scanner adapters, trusted evidence production, protected workflows, and artifact provenance verification.

## Scope and limitations

This repository evaluates the supplied JSON only. It cannot independently prove tests were run, reports are authentic, finding data is complete, or remediation is correct. It is not a substitute for a complete secure SDLC or an authorized security assessment. No production-ready or enterprise certification claim is made.

See [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md). Distributed under the MIT License.
