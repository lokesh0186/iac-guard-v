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


WORK = ["--workload", "Deployment/app/backend", "--container", "api",
        "--container-port", "9443"]


@pytest.fixture
def triple(pair):
    pair[0]["spec"]["endpoints"] = [{"targetPort": "http-metrics"}]
    pair[1]["spec"]["ports"][0]["targetPort"] = 9443
    pair.append({"kind": "Deployment", "apiVersion": "apps/v1",
                 "metadata": {"name": "backend"},
                 "spec": {"template": {
                     "metadata": {"labels": {"active": "true"}},
                     "spec": {"containers": [
                         {"name": "api", "ports": [
                             {"name": "http-metrics", "containerPort": 9443}]},
                         {"name": "sidecar"}]}}}})
    return pair


@pytest.mark.parametrize("kind", ["Deployment", "DaemonSet", "StatefulSet"])
@pytest.mark.parametrize("target", ["http-metrics", 9443])
def test_targets(triple, kind, target, invoke):
    triple[2]["kind"] = kind
    opts = ["--workload", kind + "/app/backend", *WORK[2:]]
    triple[0]["spec"]["endpoints"][0]["targetPort"] = target
    r = invoke(triple, *opts)
    assert r["schema_version"] == "monitor-container-link-v1"
    assert r["workload_document"] == 3 and r["endpoint_target"] == target
    assert r["endpoint_port"] is None and r["service_target"] == 9443
    assert r["declared_port_name"] == "http-metrics"
    assert r["declared_container"] == "api" and r["container_protocol"] == "TCP"
    assert "api:9443" in invoke(triple, *opts, console=True)
    assert "No discovery" in r["scope"]


def test_named_endpoint_and_default_service_mapping(triple, invoke):
    triple[0]["spec"]["endpoints"] = [{"port": "https"}]
    port = triple[1]["spec"]["ports"][0]
    port["targetPort"] = "http-metrics"
    assert invoke(triple, *WORK)["service_target"] == "http-metrics"
    del port["targetPort"]
    assert invoke(triple, *WORK, code=1)["reasons"] == ["SERVICE_TARGET_MISMATCH"]
    port["port"] = 9443
    assert invoke(triple, *WORK)["service_target"] == 9443
    legacy = invoke(triple)
    assert legacy["schema_version"] == "monitor-link-v1" and "workload" not in legacy


def test_target_does_not_require_service_forwarding(triple, invoke, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "ARGS", ARGS[:4] + ARGS[6:])
    triple[1]["spec"]["ports"] = [{"port": 80}]
    result = invoke(triple, *WORK)
    assert result["service_target"] is result["service_port"] is None
    assert result["result"] == "MATCH"
    invoke(triple, code=2)
    triple[0]["spec"]["endpoints"] = [{"port": "web"}]
    invoke(triple, *WORK, code=2)


def test_absent_workload_and_namespace(triple, invoke):
    assert invoke(triple[:2], *WORK, code=3)["reasons"] == ["WORKLOAD_ABSENT"]
    triple[2]["metadata"]["namespace"] = "other"
    r = invoke(triple, "--workload", "Deployment/other/backend", *WORK[2:], code=1)
    assert r["reasons"] == ["WORKLOAD_NAMESPACE_MISMATCH"]
    invoke(triple + [deepcopy(triple[2])], *WORK, code=2)


@pytest.mark.parametrize(("change", "expected"), [
    (lambda ep, svc, t: ep.update(targetPort=9100), "MONITOR_TARGET_MISMATCH"),
    (lambda ep, svc, t: ep.update(targetPort="metrics"), "MONITOR_TARGET_MISMATCH"),
    (lambda ep, svc, t: ep.update(port="wrong") or ep.pop("targetPort"), "ENDPOINT_PORT_MISMATCH"),
    (lambda ep, svc, t: svc["ports"][0].update(targetPort="bad"), "SERVICE_TARGET_MISMATCH"),
    (lambda ep, svc, t: svc["ports"][0].update(name="web"), "SERVICE_PORT_ABSENT"),
    (lambda ep, svc, t: svc["ports"][0].update(protocol="UDP"), "SERVICE_PORT_NOT_TCP"),
    (lambda ep, svc, t: t["metadata"].update(labels={}), "POD_SELECTOR_MISMATCH"),
    (lambda ep, svc, t: t["spec"]["containers"][0].update(name="other"), "CONTAINER_ABSENT"),
    (lambda ep, svc, t: t["spec"]["containers"][0].pop("ports"), "CONTAINER_PORT_ABSENT"),
    (lambda ep, svc, t: t["spec"]["containers"][0]["ports"][0].update(protocol="UDP"),
     "CONTAINER_PORT_NOT_TCP"),
])
def test_template_mismatch(triple, invoke, change, expected):
    change(triple[0]["spec"]["endpoints"][0], triple[1]["spec"], triple[2]["spec"]["template"])
    assert invoke(triple, *WORK, code=1)["reasons"] == [expected]


def test_sidecar_cannot_stand_in_for_intended_container(triple, invoke):
    main, sidecar = triple[2]["spec"]["template"]["spec"]["containers"]
    sidecar["ports"] = main.pop("ports")
    assert invoke(triple, *WORK, code=1)["reasons"] == ["CONTAINER_MISMATCH"]


@pytest.mark.parametrize("bad", [0, -1, True, 65536, "9443", "x--x", "x" * 16, None, []])
def test_invalid_target_port(triple, invoke, bad):
    triple[0]["spec"]["endpoints"][0]["targetPort"] = bad
    invoke(triple, *WORK, code=2)


@pytest.mark.parametrize("opts", [WORK[:2], WORK[2:], ["--workload", "Pod/app/p", *WORK[2:]],
                                  [*WORK[:-1], "0"], [*WORK[:-1], "65536"]])
def test_invalid_workload_request(triple, invoke, opts):
    invoke(triple, *opts, code=2)


@pytest.mark.parametrize("change", [
    lambda e, s, p: s.update(selector={}),
    lambda e, s, p: s.update(type="ExternalName"),
    lambda e, s, p: s.update(clusterIP="None"),
    lambda e, s, p: e.update(port="https"),
    lambda e, s, p: p.update(initContainers=[{"name": "boot", "ports": [{}]}]),
    lambda e, s, p: p["containers"][1].update(name="api"),
    lambda e, s, p: p["containers"][1].update(ports=[{"containerPort": 9443}]),
    lambda e, s, p: p["containers"][1].update(ports=[{"name": "http-metrics", "containerPort": 443}]),
    lambda e, s, p: p["containers"][0]["ports"][0].update(containerPort=True),
    lambda e, s, p: p["containers"][0]["ports"][0].update(protocol="QUIC"),
])
def test_ambiguous_target_input(triple, invoke, change):
    change(triple[0]["spec"]["endpoints"][0], triple[1]["spec"],
           triple[2]["spec"]["template"]["spec"])
    invoke(triple, *WORK, code=2)
