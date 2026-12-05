"""Public smoke tests for Kubernetes CIS check review."""

from __future__ import annotations

import pytest

from k8scis import (
    DEFAULT_POLICY,
    STAGES,
    bind_scan,
    evaluate_checks,
    judge,
    load_scan,
    normalize_check,
    normalize_namespace,
    profile,
    run_k8s_review,
)


def check(cid="1.1.1", level=1, severity="critical", status="pass", namespace="default"):
    return {
        "id": cid,
        "level": level,
        "severity": severity,
        "status": status,
        "namespace": namespace,
    }


def scan(checks=None, profile="l1", exempt=None, justification=""):
    return {
        "id": "ks-1",
        "profile": profile,
        "checks": [check()] if checks is None else list(checks),
        "exempt": [] if exempt is None else list(exempt),
        "justification": justification,
    }


def bound(document):
    return bind_scan(load_scan(document))


def evaluated(document):
    return evaluate_checks(bound(document))


def test_profile_and_namespace_folding():
    front = profile()
    assert front["policy"] == DEFAULT_POLICY and front["strict"] is True
    assert front["stages"] == list(STAGES)
    assert front["namespaces"] == ["default", "kube-system", "monitoring", "payment", "staging"]
    assert front["min_justification"] == 12
    assert normalize_namespace("Kube System") == "kube-system"
    assert normalize_namespace("kube_system") == "kube-system"
    assert normalize_namespace(" KUBE-SYSTEM ") == "kube-system"
    assert normalize_check("1.1.1") == "1.1.1"
    assert normalize_check(" 1 1 1 ") == "1.1.1"
    with pytest.raises(ValueError):
        normalize_namespace("kube system $")
    with pytest.raises(ValueError):
        profile("loose")


def test_parsing_refuses_repeated_checks():
    twice = scan([check("1.1.1"), check("1 1 1", severity="high")])
    with pytest.raises(ValueError):
        load_scan(twice)
    bad_status = scan([check("1.1.1", status="skipped")])
    with pytest.raises(ValueError):
        load_scan(bad_status)
    assert load_scan(scan())["stages"] == ["parse"]


def test_binding_applies_profile_and_exemptions():
    unknown = scan([check(namespace="prod")])
    with pytest.raises(ValueError):
        bound(unknown)
    filtered = scan([check("1.1.1", level=1), check("1.1.2", level=2)], profile="l1")
    assert len(bound(filtered)["checks"]) == 1
    skipped = scan(
        [check("1.1.1", severity="high", namespace="kube-system")],
        exempt=["kube-system"],
        justification="twelve chars",
    )
    assert bound(skipped)["skipped"] == ["1.1.1"]
    critical = scan(
        [check("1.1.1", severity="critical", namespace="kube-system")],
        exempt=["Kube System"],
        justification="twelve chars",
    )
    assert bound(critical)["skipped"] == []


def test_verdicts_cover_failures_and_warnings():
    failing = scan([check("1.1.1", severity="high", status="fail")])
    assert run_k8s_review(failing)["verdict"] == "fail"
    assert run_k8s_review(failing, "relaxed")["verdict"] == "pass"
    warning = scan([check("1.1.1", severity="high", status="warn")])
    assert run_k8s_review(warning)["verdict"] == "fail"
    assert run_k8s_review(warning, "relaxed")["verdict"] == "pass"
    critical = scan([check("1.1.1", severity="critical", status="fail")])
    assert run_k8s_review(critical)["verdict"] == "fail"
    relaxed = run_k8s_review(critical, "relaxed")
    assert relaxed["verdict"] == "fail"
    assert relaxed["counts"]["blocking"] == ["1.1.1"]
    assert judge(evaluated(scan()))["verdict"] == "pass"


def test_exemption_reason_and_counters():
    exact = scan(
        [
            check("1.1.1", severity="high", namespace="kube-system"),
            check("1.1.2", severity="high"),
        ],
        exempt=["kube-system"],
        justification="twelve chars",
    )
    out = run_k8s_review(exact)
    assert out["skipped"] == ["1.1.1"]
    assert out["counts"] == {
        "checks": 2,
        "evaluated": 1,
        "skipped": ["1.1.1"],
        "blocking": [],
    }
    assert out["verdict"] == "pass"
    with pytest.raises(ValueError):
        load_scan(scan([check()], exempt=["kube-system"], justification="eleven char"))
    with pytest.raises(ValueError):
        load_scan(scan([check()], exempt=["kube-system"], justification="n/a"))