"""Kubernetes CIS checks: profile binding, exemptions and verdicts."""

from __future__ import annotations

ERROR = "invalid benchmark transcript"
STAGES = ("parse", "bind", "evaluate", "policy", "report")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
PROFILES = ("l1", "l2")
SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("fail", "pass", "warn")
NAMESPACES = ("default", "kube-system", "monitoring", "payment", "staging")
MIN_JUSTIFICATION = 12
PLACEHOLDERS = ("n/a", "na", "none", "tbd")
MAX_CHECKS = 12
MAX_EXEMPT = 4
MAX_LABEL = 16
NAMESPACE_SEPARATORS = " -_."


def _base(state, stage):
    state = dict(state)
    state["stage"] = stage
    state["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    return state


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verdict": "undetermined",
        "outcomes": {},
        "counts": {"checks": 0, "evaluated": 0, "skipped": [], "blocking": []},
    }


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    if any(char.isspace() for char in value):
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the transcript budget and the verdict vocabulary."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "profiles": list(PROFILES),
        "severities": list(SEVERITIES),
        "statuses": list(STATUSES),
        "namespaces": list(NAMESPACES),
        "min_justification": MIN_JUSTIFICATION,
        "strict": policy == "strict",
        "stages": list(STAGES),
    }


def normalize_check(value):
    """Fold one CIS check number into canonical dotted form."""
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    text = value.strip().lower()
    parts = []
    for chunk in (
        text.replace("-", " ")
        .replace(".", " ")
        .split()
    ):
        if not chunk.isdigit():
            raise ValueError(ERROR)
        parts.append(str(int(chunk)))
    if not 2 <= len(parts) <= 4:
        raise ValueError(ERROR)
    result = ".".join(parts)
    if len(result) > MAX_LABEL:
        raise ValueError(ERROR)
    return result


def normalize_namespace(value):
    """Fold one namespace spelling into the lowercase dashed form."""
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    text = value.strip().lower()
    out = []
    for char in text:
        if char.isalnum():
            out.append(char)
        elif char in NAMESPACE_SEPARATORS:
            if out and out[-1] != "-":
                out.append("-")
        else:
            raise ValueError(ERROR)
    folded = "".join(out).strip("-")
    if not 1 <= len(folded) <= MAX_LABEL:
        raise ValueError(ERROR)
    return folded


def load_scan(document):
    """Parse one transcript and index the checks it reports."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"id", "profile", "checks", "exempt", "justification"}:
        raise ValueError(ERROR)
    ident = _text(document["id"], MAX_LABEL)
    if document["profile"] not in PROFILES:
        raise ValueError(ERROR)
    checks_in = document["checks"]
    exempt_in = document["exempt"]
    if not isinstance(checks_in, list) or not 1 <= len(checks_in) <= MAX_CHECKS:
        raise ValueError(ERROR)
    if not isinstance(exempt_in, list) or len(exempt_in) > MAX_EXEMPT:
        raise ValueError(ERROR)
    checks = []
    seen = set()
    for item in checks_in:
        if not isinstance(item, dict) or set(item) != {
            "id",
            "level",
            "severity",
            "status",
            "namespace",
        }:
            raise ValueError(ERROR)
        cid = normalize_check(item["id"])
        if cid in seen:
            raise ValueError(ERROR)
        seen.add(cid)
        if item["level"] not in (1, 2):
            raise ValueError(ERROR)
        if item["severity"] not in SEVERITIES:
            raise ValueError(ERROR)
        if item["status"] not in STATUSES:
            raise ValueError(ERROR)
        checks.append(
            {
                "id": cid,
                "level": item["level"],
                "severity": item["severity"],
                "status": item["status"],
                "namespace": normalize_namespace(item["namespace"]),
            }
        )
    exempt = []
    for raw in exempt_in:
        value = normalize_namespace(raw)
        if value in exempt:
            raise ValueError(ERROR)
        exempt.append(value)
    justification = document["justification"]
    if not isinstance(justification, str) or len(justification) > 160:
        raise ValueError(ERROR)
    if exempt:
        reason = justification.strip().lower()
        if not reason or reason in PLACEHOLDERS:
            raise ValueError(ERROR)
        if len(reason) < MIN_JUSTIFICATION:
            raise ValueError(ERROR)
    state = {
        "state": "parsed",
        "id": ident,
        "profile": document["profile"],
        "checks": checks,
        "exempt": exempt,
        "justification": justification.strip(),
    }
    return _base(state, "parse")


def bind_scan(parsed):
    """Apply the profile and the namespace exemptions to the transcript."""
    if parsed.get("state") != "parsed":
        return parsed
    exempt = parsed["exempt"]
    for value in exempt:
        if value not in NAMESPACES:
            raise ValueError(ERROR)
    for item in parsed["checks"]:
        if item["namespace"] not in NAMESPACES:
            raise ValueError(ERROR)
    kept = []
    skipped = []
    for item in parsed["checks"]:
        if parsed["profile"] == "l1" and item["level"] == 2:
            continue
        if item["namespace"] in exempt and item["severity"] != "critical":
            skipped.append(item["id"])
            continue
        kept.append(dict(item))
    state = dict(parsed)
    state["checks"] = kept
    state["skipped"] = skipped
    state["state"] = "bound"
    return _base(state, "bind")


def evaluate_checks(bound):
    """Decide which checks failed and which of them were critical."""
    if bound.get("state") != "bound":
        return bound
    outcomes = {}
    failed = []
    warned = []
    critical = []
    for item in bound["checks"]:
        outcomes[item["id"]] = {
            "severity": item["severity"],
            "status": item["status"],
            "namespace": item["namespace"],
        }
        if item["status"] == "fail":
            failed.append(item["id"])
            if item["severity"] == "critical":
                critical.append(item["id"])
        elif item["status"] == "warn":
            warned.append(item["id"])
    state = dict(bound)
    state["outcomes"] = outcomes
    state["failed"] = sorted(failed)
    state["warned"] = sorted(warned)
    state["critical_failed"] = sorted(critical)
    state["state"] = "evaluated"
    return _base(state, "evaluate")


def judge(state, policy=DEFAULT_POLICY):
    """Decide the verdict a policy draws from the evaluated checks."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "evaluated":
        return state
    blocking = []
    if policy == "strict":
        blocking.extend(state["failed"])
        blocking.extend(state["warned"])
    else:
        blocking.extend(state["critical_failed"])
    blocking = sorted(set(blocking))
    verdict = "fail" if blocking else "pass"
    state = dict(state)
    state["verdict"] = verdict
    state["counts"] = {
        "checks": len(state["checks"]) + len(state["skipped"]),
        "evaluated": len(state["checks"]),
        "skipped": sorted(state["skipped"]),
        "blocking": blocking,
    }
    state["policy"] = policy
    state["state"] = "judged"
    return _base(state, "policy")


def run_k8s_review(document, policy=DEFAULT_POLICY):
    """Walk parse, bind, evaluate, policy and report for one transcript."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = load_scan(document)
    except ValueError:
        return _reject("parse", "malformed_transcript")
    try:
        bound = bind_scan(parsed)
    except ValueError:
        return _reject("bind", "unknown_namespace")
    evaluated = evaluate_checks(bound)
    if evaluated.get("state") != "evaluated":
        return _reject("evaluate", "incomplete_evaluation")
    judged = judge(evaluated, policy)
    return {
        "state": "reported",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "verdict": judged["verdict"],
        "outcomes": {
            cid: dict(judged["outcomes"][cid])
            for cid in sorted(judged["outcomes"])
        },
        "skipped": sorted(judged["skipped"]),
        "counts": dict(judged["counts"]),
        "policy": policy,
    }