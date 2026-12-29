#!/usr/bin/env python3
"""Evaluate normalized security gate evidence against an explicit policy."""
import argparse
import json
import sys
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "informational")

class ValidationError(ValueError):
    pass

def require_object(value, label):
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be an object")
    return value

def read_object(path):
    try:
        return require_object(json.loads(Path(path).read_text(encoding="utf-8")), str(path))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Cannot load {path}: {exc}") from exc

def require_nonnegative_int(value, label):
    if type(value) is not int or value < 0:
        raise ValidationError(f"{label} must be a nonnegative integer")
    return value

def string_list(value, label):
    if not isinstance(value, list) or not value or any(not isinstance(x, str) or not x.strip() for x in value):
        raise ValidationError(f"{label} must be a nonempty list of nonempty strings")
    if len(set(value)) != len(value):
        raise ValidationError(f"{label} must not contain duplicates")
    return value

def evaluate(policy, evidence):
    policy = require_object(policy, "policy")
    evidence = require_object(evidence, "evidence")
    if type(policy.get("version")) is not int or policy["version"] != 1:
        raise ValidationError("policy.version must be 1")
    required = string_list(policy.get("required_gates"), "policy.required_gates")
    limits = require_object(policy.get("max_findings"), "policy.max_findings")
    unexpected = set(limits) - set(SEVERITIES)
    if unexpected:
        raise ValidationError("Unknown severity limits: " + ", ".join(sorted(unexpected)))
    if not {"critical", "high"} <= set(limits):
        raise ValidationError("policy.max_findings must explicitly set critical and high limits")
    for severity, limit in limits.items():
        require_nonnegative_int(limit, f"policy.max_findings.{severity}")
    if type(evidence.get("version")) is not int or evidence["version"] != 1:
        raise ValidationError("evidence.version must be 1")
    artifact = evidence.get("artifact")
    if not isinstance(artifact, str) or not artifact.strip():
        raise ValidationError("evidence.artifact must be a nonempty string")
    gates = require_object(evidence.get("gates"), "evidence.gates")
    all_findings = require_object(evidence.get("findings"), "evidence.findings")
    if set(all_findings) != set(SEVERITIES):
        raise ValidationError("evidence.findings must include exactly all five severity keys")
    for severity in SEVERITIES:
        require_nonnegative_int(all_findings[severity], f"evidence.findings.{severity}")
    checks = []
    for name in required:
        if name not in gates:
            checks.append({"check": f"gate:{name}", "status": "fail", "reason": "missing evidence"})
            continue
        gate = require_object(gates[name], f"evidence.gates.{name}")
        status = gate.get("status")
        if status not in ("pass", "fail", "skipped", "error"):
            raise ValidationError(f"evidence.gates.{name}.status must be pass, fail, skipped or error")
        reference = gate.get("reference")
        if not isinstance(reference, str) or not reference.strip():
            raise ValidationError(f"evidence.gates.{name}.reference must be a nonempty string")
        checks.append({"check": f"gate:{name}", "status": "pass" if status == "pass" else "fail",
                       "reason": f"reported {status}", "reference": reference})
    for severity in SEVERITIES:
        if severity in limits:
            value, limit = all_findings[severity], limits[severity]
            checks.append({"check": f"findings:{severity}", "status": "pass" if value <= limit else "fail",
                           "reason": f"{value} findings; limit {limit}"})
    return {"artifact": artifact, "status": "pass" if all(c["status"] == "pass" for c in checks) else "fail",
            "checks": checks}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        result = evaluate(read_object(args.policy), read_object(args.evidence))
    except ValidationError as exc:
        print(f"Invalid input: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=True))
    else:
        print(f"{result['status'].upper()}: {result['artifact']}")
        for item in result["checks"]:
            print(f"[{item['status'].upper()}] {item['check']}: {item['reason']}")
    return 0 if result["status"] == "pass" else 1

if __name__ == "__main__":
    raise SystemExit(main())
