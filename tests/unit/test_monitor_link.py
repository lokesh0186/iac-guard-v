"""Regression cases for the bounded pre-relabeling CLI."""
import hashlib
import io
import json
import sys
from copy import deepcopy

import pytest
import yaml

from iac_guard_v.monitor_link import main

ARGS = ["--monitor", "obs/front", "--service", "app/backend",
        "--port", "https", "--default-namespace", "app"]


@pytest.fixture
def pair():
    return [
        {"kind": "ServiceMonitor", "apiVersion": "monitoring.coreos.com/v1",
         "metadata": {"name": "front", "namespace": "obs"},
         "spec": {"namespaceSelector": {"matchNames": ["app"]},
                  "selector": {"matchLabels": {"role": "api"}},
                  "endpoints": [{"port": "https", "relabelings": []}]}},
        {"kind": "Service", "apiVersion": "v1",
         "metadata": {"name": "backend", "labels": {"role": "api"}},
         "spec": {"selector": {"active": "true"},
                  "ports": [{"name": "https", "port": 443}]}}]


@pytest.fixture
def invoke(monkeypatch, capsys):
    def call(data, *args, code=0, console=False):
        raw = data if isinstance(data, bytes) else yaml.safe_dump_all(data).encode()
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw)))
        result = main(ARGS + list(args) + ([] if console else ["--format", "json"]))
        out, err = capsys.readouterr()
        assert result == code, (out, err)
        if code == 2:
            assert not out and json.loads(err)["reason_code"] == "INVALID_REQUEST"
            assert "PRIVATE_SENTINEL" not in err
            return
        assert not err
        if console:
            return out
        report = json.loads(out)
        assert report["exit_code"] == code
        assert report["input_sha256"] == hashlib.sha256(raw).hexdigest()
        return report
    return call


def test_pre_relabeling_and_scheme(pair, invoke):
    expected = invoke(pair)
    assert expected["result"] == "MATCH"
    assert expected["matched_services"] == ["app/backend"]
    assert expected["scheme"] == "http" and expected["scheme_defaulted"]
    assert expected["relabelings_present"] and expected["service_port"] == 443
    assert expected["monitor_document"] == 1 and expected["service_document"] == 2
    assert "before relabeling" in invoke(pair, console=True)
    assert invoke(pair, "--scheme", "https", code=1)["reasons"] == ["SCHEME_MISMATCH"]
    pair[0]["spec"]["endpoints"].append({"port": "https", "scheme": "https"})
    second = invoke(pair, "--endpoint-index", "1", "--scheme", "https")
    assert second["scheme"] == "https" and not second["scheme_defaulted"]


def test_multiple_services_and_expressions(pair, invoke):
    spec = pair[0]["spec"]
    spec["namespaceSelector"] = {"any": True}
    spec["selector"] = {"matchExpressions": [
        {"key": "role", "operator": "In", "values": ["api"]},
        {"key": "disabled", "operator": "DoesNotExist"}]}
    other = deepcopy(pair[1])
    other["metadata"]["namespace"] = "extra"
    pair.append(other)
    assert invoke(pair)["matched_services"] == ["app/backend", "extra/backend"]
    pair[1]["metadata"]["labels"]["disabled"] = "true"
    report = invoke(pair, code=1)
    assert report["matched_services"] == ["extra/backend"]
    assert report["reasons"] == ["SELECTOR_MISMATCH"]


def test_independent_failures(pair, invoke):
    spec = pair[0]["spec"]
    del spec["namespaceSelector"]
    assert invoke(pair, code=1)["reasons"] == ["NAMESPACE_MISMATCH"]
    spec["namespaceSelector"] = {"matchNames": []}
    assert invoke(pair, code=1)["reasons"] == ["NAMESPACE_MISMATCH"]
    pair[0]["metadata"]["namespace"] = "app"
    spec["endpoints"][0]["port"] = "metrics"
    spec["selector"]["matchLabels"]["role"] = "worker"
    report = invoke(pair, "--monitor", "app/front", code=1)
    assert report["reasons"] == ["SELECTOR_MISMATCH", "ENDPOINT_PORT_MISMATCH",
                                 "SERVICE_PORT_ABSENT"]


@pytest.mark.parametrize("protocol", ["UDP", "SCTP"])
def test_protocol(pair, invoke, protocol):
    pair[1]["spec"]["ports"][0]["protocol"] = protocol
    assert invoke(pair, code=1)["reasons"] == ["SERVICE_PORT_NOT_TCP"]


def test_missing(pair, invoke):
    assert invoke(pair[:1], code=3)["reasons"] == ["SERVICE_ABSENT"]
    assert invoke(pair[1:], code=3)["reasons"] == ["MONITOR_ABSENT"]
    assert "NOT_EVALUATED" in invoke([], code=3, console=True)
    del pair[1]["spec"]["ports"][0]["name"]
    assert invoke(pair, code=1)["reasons"] == ["SERVICE_PORT_ABSENT"]


@pytest.mark.parametrize("change", [
    lambda sm, s: sm.update(apiVersion="unknown"),
    lambda sm, s: sm.update(kind="List"),
    lambda sm, s: s.update(spec=[]),
    lambda sm, s: s["metadata"].update(name="bad/identity"),
    lambda sm, s: s["metadata"].update(labels={"thing": False}),
    lambda sm, s: s["spec"]["ports"].append(dict(name="https", port=443)),
    lambda sm, s: s["spec"]["ports"][0].update(port=True),
    lambda sm, s: s["spec"]["ports"][0].update(port=65536),
    lambda sm, s: s["spec"]["ports"][0].update(protocol="QUIC"),
    lambda sm, s: sm["spec"].update(selector={"PRIVATE_SENTINEL": 1}),
    lambda sm, s: sm["spec"].update(selector={"matchExpressions": [{"key": "x", "operator": []}]}),
    lambda sm, s: sm["spec"].update(namespaceSelector={"any": "false"}),
    lambda sm, s: sm["spec"].update(namespaceSelector={"any": True, "matchNames": ["app"]}),
    lambda sm, s: sm["spec"].update(namespaceSelector={"bad": "ns"}),
    lambda sm, s: sm["spec"].update(endpoints=[]),
    lambda sm, s: sm["spec"]["endpoints"][0].update(targetPort=8080),
    lambda sm, s: sm["spec"]["endpoints"][0].update(scheme="tcp"),
    lambda sm, s: sm["spec"]["endpoints"][0].update(port=123),
])
def test_invalid_resource(pair, invoke, change):
    change(*pair)
    invoke(pair, code=2)


@pytest.mark.parametrize("raw", [
    b"not a manifest", b"\xff", b"---\nkind: [", b"value: &x [*x]",
    b"PRIVATE_SENTINEL: 1\nPRIVATE_SENTINEL: 2", b"1: value",
    b"[" * 66 + b"]" * 66, b"---\n" * 2049, b"<<: {x: y}",
    b"!custom a", b"x: !!set {a: null}",
])
def test_invalid_stream(raw, invoke):
    invoke(raw, code=2)


def test_limits_and_duplicate_identity(pair, invoke):
    invoke(b" " * (8 * 1024 * 1024 + 1), code=2)
    invoke(pair + [deepcopy(pair[0])], code=2)
    invoke(pair, "--endpoint-index", "-1", code=2)
    invoke(pair, "--monitor", "front", code=2)
    invoke(pair, "--endpoint-index", "5", code=2)
    other = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "ignore"}}
    assert invoke([other] + pair)["monitor_document"] == 2
