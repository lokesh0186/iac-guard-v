"""Explicit ServiceMonitor-to-Service checks on a bounded, rendered YAML stream."""
from __future__ import annotations

import argparse
import hashlib
import sys
import json
import re
from typing import BinaryIO, TextIO

import yaml

from . import __version__
from .cancellation import Cancelled, cancellation_boundary
from .models import DomainError
from .native_properties.selectors import evaluate_label_selector
from .native_properties.universe import _StrictSafeLoader

_MAX_BYTES = 8 * 1024 * 1024
_DNS = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
_SCOPE = "Static Service link before relabeling only. No workload, discovery or scrape verdict."


_WORKLOADS = ("Deployment", "DaemonSet", "StatefulSet")
_TARGET_SCOPE = ("Static alignment of one Service, Pod template and container port "
                 "before relabeling. No discovery, listener or scrape verdict.")


class _Loader(_StrictSafeLoader):
    depth = nodes = 0

    def compose_node(self, parent, index):
        self.depth += 1
        self.nodes += 1
        if self.depth > 64 or self.nodes > 200_000:
            raise DomainError("Render exceeds node or nesting limit")
        node = super().compose_node(parent, index)
        self.depth -= 1
        if node.tag in {"tag:yaml.org,2002:merge", "tag:yaml.org,2002:set",
                        "tag:yaml.org,2002:pairs", "tag:yaml.org,2002:omap"}:
            raise DomainError("Unsupported YAML collection")
        return node


def _require(ok, message):
    if not ok:
        raise DomainError(message)


def _name(value, *, subdomain=False):
    _require(isinstance(value, str) and len(value) <= 253
             and all(_DNS.fullmatch(s) for s in (value.split(".") if subdomain else [value])),
             "Invalid Kubernetes name or namespace")
    return value


def _pair(value, *, monitor=False):
    parts = value.split("/")
    _require(len(parts) == 2, "Expected namespace/name")
    return _name(parts[0]), _name(parts[1], subdomain=monitor)


def _inventory(data, default, workload_kind=None):
    index = {}
    versions = {"Service": "v1", "ServiceMonitor": "monitoring.coreos.com/v1"}
    if workload_kind:
        versions[workload_kind] = "apps/v1"
    try:
        for i, doc in enumerate(yaml.load_all(data.decode("utf-8"), Loader=_Loader), 1):
            _require(i <= 2048, "Too many YAML documents")
            if doc is None:
                continue
            _require(isinstance(doc, dict) and isinstance(doc.get("kind"), str)
                     and doc["kind"] and isinstance(doc.get("apiVersion"), str)
                     and doc["apiVersion"], "Expected rendered Kubernetes objects")
            kind = doc["kind"]
            _require(not kind.endswith("List"), "Expand list objects before checking")
            if kind not in versions:
                continue
            _require(doc["apiVersion"] == versions[kind], "Unsupported resource API")
            meta = doc.get("metadata")
            _require(isinstance(meta, dict) and isinstance(doc.get("spec"), dict),
                     "Missing metadata or spec")
            key = (kind, _name(meta.get("namespace", default)),
                   _name(meta.get("name"), subdomain=kind != "Service"))
            _require(key not in index, "Duplicate resource identity")
            index[key] = i, doc
    except DomainError:
        raise
    except (yaml.YAMLError, ValueError, OverflowError, RecursionError) as exc:
        raise DomainError("Invalid or unsupported rendered YAML") from exc
    return index


def _namespaces(spec, namespace):
    scope = spec.get("namespaceSelector", {})
    _require(isinstance(scope, dict) and not set(scope) - {"any", "matchNames"},
             "Unsupported namespaceSelector")
    names = scope.get("matchNames", [])
    any_ns = scope.get("any", False)
    _require(type(any_ns) is bool and isinstance(names, list) and not (any_ns and names),
             "Invalid namespaceSelector")
    return None if any_ns else {_name(n) for n in names} or {namespace}


def _ports(service):
    ports = service["spec"].get("ports")
    _require(isinstance(ports, list) and ports, "Expected Service ports")
    result = {}
    for port in ports:
        _require(isinstance(port, dict) and type(port.get("port")) is int
                 and 1 <= port["port"] <= 65535, "Invalid Service port number")
        name = port.get("name")
        if name is not None:
            _name(name)
        _require((name is not None or len(ports) == 1) and name not in result,
                 "Ambiguous Service port name")
        protocol = port.get("protocol", "TCP")
        _require(protocol in ("TCP", "UDP", "SCTP"), "Invalid Service port protocol")
        result[name] = (port["port"], protocol)
    return result


def _matches(selector, labels):
    try:
        return evaluate_label_selector(selector, labels).matched
    except (DomainError, TypeError) as exc:
        raise DomainError("Invalid Service selector or labels") from exc


def _target(value):
    if type(value) is int:
        _require(1 <= value <= 65535, "Invalid target port number")
    else:
        _name(value)
        _require(len(value) <= 15 and "--" not in value and not value.isdigit(),
                 "Invalid target port name")
    return value


def _workload_request(args):
    options = (args.workload, args.container, args.container_port)
    if all(v is None for v in options):
        return None
    _require(all(v is not None for v in options),
             "Supply --workload, --container and --container-port together")
    parts = args.workload.split("/")
    _require(len(parts) == 3 and parts[0] in _WORKLOADS, "Expected Kind/namespace/name")
    _name(args.container)
    _target(args.container_port)
    return parts[0], _name(parts[1]), _name(parts[2], subdomain=True)


def _declared_ports(pod):
    containers = pod.get("containers")
    _require(isinstance(containers, list) and containers, "Missing containers")
    # Init containers can include restartable sidecars with their own named ports.
    init = pod.get("initContainers", [])
    _require(isinstance(init, list) and all(isinstance(c, dict) and "ports" not in c
                                           for c in init), "Unsupported init container ports")
    names, by_number, port_names = set(), {}, set()
    for container in containers:
        _require(isinstance(container, dict), "Invalid container")
        name = _name(container.get("name"))
        _require(name not in names, "Duplicate container name")
        names.add(name)
        ports = container.get("ports", [])
        _require(isinstance(ports, list), "Invalid container ports")
        for port in ports:
            _require(isinstance(port, dict) and type(port.get("containerPort")) is int,
                     "Expected numeric containerPort")
            number = _target(port["containerPort"])
            label = None
            if "name" in port:
                label = _target(port["name"])
                _require(isinstance(label, str) and label not in port_names,
                         "Invalid or ambiguous container port name")
                port_names.add(label)
            protocol = port.get("protocol", "TCP")
            _require(protocol in ("TCP", "UDP", "SCTP"), "Invalid container protocol")
            by_number.setdefault(number, []).append((name, label, protocol))
    return names, by_number


def _alignment(args, svc, workload, endpoint_target, reasons):
    spec = svc["spec"]
    selector = spec.get("selector")
    _require(spec.get("type", "ClusterIP") in ("ClusterIP", "NodePort", "LoadBalancer")
             and isinstance(selector, dict) and selector, "Expected a Pod-selecting Service")
    _require(args.port is None or spec.get("clusterIP") != "None",
             "Headless Service forwarding is outside this check")
    template = workload["spec"].get("template")
    _require(isinstance(template, dict) and isinstance(template.get("metadata"), dict)
             and isinstance(template.get("spec"), dict), "Invalid Pod template")
    labels = template["metadata"].get("labels", {})
    if not _matches({"matchLabels": selector}, labels):
        reasons.append("POD_SELECTOR_MISMATCH")
    names, declared = _declared_ports(template["spec"])
    candidates = declared.get(args.container_port, [])
    _require(len(candidates) <= 1, "Ambiguous container port number")
    name, label, protocol = candidates[0] if candidates else (None, None, None)
    if args.container not in names:
        reasons.append("CONTAINER_ABSENT")
    elif name is None:
        reasons.append("CONTAINER_PORT_ABSENT")
    elif name != args.container:
        reasons.append("CONTAINER_MISMATCH")
    if protocol and protocol != "TCP":
        reasons.append("CONTAINER_PORT_NOT_TCP")
    service_target = next((_target(p.get("targetPort", p["port"])) for p in spec["ports"]
                           if args.port is not None and p.get("name") == args.port), None)
    # Each reference independently has to identify the same declaration.
    if candidates:
        if service_target is not None and service_target not in (label, args.container_port):
            reasons.append("SERVICE_TARGET_MISMATCH")
        if endpoint_target is not None and endpoint_target not in (label, args.container_port):
            reasons.append("MONITOR_TARGET_MISMATCH")
    return dict(service_target=service_target, endpoint_target=endpoint_target,
                declared_container=name, declared_port_name=label, container_protocol=protocol)


def check(args, data: bytes) -> dict:
    _require(len(data) <= _MAX_BYTES, "Render exceeds 8 MiB")
    monitor_ns, monitor = _pair(args.monitor, monitor=True)
    svc_ns, service = _pair(args.service)
    if args.port is not None:
        _name(args.port)
    _require(args.endpoint_index >= 0, "Expected nonnegative endpoint index")
    key = _workload_request(args)
    _require(key or args.port is not None, "Expected --port without workload mode")
    inventory = _inventory(data, _name(args.default_namespace), key[0] if key else None)
    mi, sm = inventory.get(("ServiceMonitor", monitor_ns, monitor), (None, None))
    si, svc = inventory.get(("Service", svc_ns, service), (None, None))
    report = {
        "schema_version": "monitor-link-v1", "product_version": __version__,
        "scope": _SCOPE, "input_sha256": hashlib.sha256(data).hexdigest(),
        "default_namespace": args.default_namespace,
        "monitor": args.monitor, "monitor_document": mi, "service": args.service,
        "service_document": si, "endpoint_index": args.endpoint_index,
        "expected_port": args.port, "expected_scheme": args.scheme,
    }
    resources = [(sm, "MONITOR_ABSENT"), (svc, "SERVICE_ABSENT")]
    if key:
        wi, workload = inventory.get(key, (None, None))
        resources.append((workload, "WORKLOAD_ABSENT"))
        report.update(schema_version="monitor-container-link-v1", scope=_TARGET_SCOPE,
                      workload=args.workload, workload_document=wi,
                      expected_container=args.container, expected_container_port=args.container_port)
    missing = [reason for resource, reason in resources if resource is None]
    if missing:
        return dict(report, result="NOT_EVALUATED", reasons=missing, exit_code=3)

    spec = sm["spec"]
    endpoints = spec.get("endpoints")
    _require(isinstance(endpoints, list) and args.endpoint_index < len(endpoints),
             "Missing or out-of-range endpoint")
    endpoint = endpoints[args.endpoint_index]
    _require(isinstance(endpoint, dict), "Expected an endpoint")
    endpoint_target = None
    if "targetPort" in endpoint:
        _require(key and "port" not in endpoint,
                 "Use workload mode for targetPort alone, or specify port alone")
        endpoint_target = _target(endpoint["targetPort"])
        port = None
    else:
        _require(args.port is not None, "Expected --port for a named Service endpoint")
        port = _name(endpoint.get("port"))
    scheme = endpoint.get("scheme", "http")
    _require(scheme in ("http", "https"), "Unsupported scrape scheme")
    allowed = _namespaces(spec, monitor_ns)
    selector = spec.get("selector")
    matched = sorted(
        f"{ns}/{name}" for (kind, ns, name), (_, doc) in inventory.items()
        if kind == "Service" and (allowed is None or ns in allowed)
        and _matches(selector, doc["metadata"].get("labels", {}))
    )
    selected = _matches(selector, svc["metadata"].get("labels", {}))
    ports = _ports(svc)
    number, protocol = (ports.get(args.port if key else port, (None, None))
                        if args.port is not None else (None, None))
    reasons = []
    if allowed is not None and svc_ns not in allowed:
        reasons.append("NAMESPACE_MISMATCH")
    if not selected:
        reasons.append("SELECTOR_MISMATCH")
    if port is not None and port != args.port:
        reasons.append("ENDPOINT_PORT_MISMATCH")
    if args.port is not None and number is None:
        reasons.append("SERVICE_PORT_ABSENT")
    elif protocol is not None and protocol != "TCP":
        reasons.append("SERVICE_PORT_NOT_TCP")
    if args.scheme is not None and scheme != args.scheme:
        reasons.append("SCHEME_MISMATCH")
    if key:
        if key[1] != svc_ns:
            reasons.append("WORKLOAD_NAMESPACE_MISMATCH")
        report.update(_alignment(args, svc, workload, endpoint_target, reasons))
    return dict(report, matched_services=matched, endpoint_port=port,
                service_port=number, protocol=protocol, scheme=scheme,
                scheme_defaulted="scheme" not in endpoint,
                relabelings_present="relabelings" in endpoint,
                result="MISMATCH" if reasons else "MATCH", reasons=reasons,
                exit_code=1 if reasons else 0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="iac-guard-monitor-link", allow_abbrev=False,
        description="Read rendered YAML from stdin. Default: " + _SCOPE,
        epilog="0 match, 1 mismatch, 2 invalid input, 3 absent object, 4 internal error.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--monitor", required=True, metavar="NAMESPACE/NAME")
    parser.add_argument("--service", required=True, metavar="NAMESPACE/NAME")
    parser.add_argument("--port", help="named TCP Service port (optional for targetPort in workload mode)")
    parser.add_argument("--workload", metavar="KIND/NAMESPACE/NAME",
                        help="also check a Deployment, DaemonSet or StatefulSet Pod template")
    parser.add_argument("--container", help="expected regular container in the template")
    parser.add_argument("--container-port", type=int, help="expected TCP container port number")
    parser.add_argument("--endpoint-index", type=int, default=0)
    parser.add_argument("--default-namespace", required=True)
    parser.add_argument("--scheme", choices=("http", "https"))
    parser.add_argument("--format", choices=("console", "json"), default="console")

    try:
        with cancellation_boundary():
            return run(parser.parse_args(argv), sys.stdin.buffer, sys.stdout)
    except DomainError as exc:
        code, reason, detail = 2, "INVALID_REQUEST", str(exc)
    except Cancelled:
        code, reason, detail = 3, "EXECUTION_CANCELLED", "Execution cancelled"
    except Exception:
        code, reason, detail = 4, "UNEXPECTED_INTERNAL_ERROR", "Could not check render"
    sys.stderr.write(json.dumps({"schema_version": "request-error-v1", "exit_code": code,
                                 "reason_code": reason, "detail": detail}, sort_keys=True) + "\n")
    return code


def run(args, stream: BinaryIO, output: TextIO) -> int:
    report = check(args, stream.read(_MAX_BYTES + 1))
    if args.format == "json":
        output.write(json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n")
    else:
        target = (f" -> {args.workload}/{args.container}:{args.container_port}"
                  if args.workload else "")
        port = f":{args.port}" if args.port else ""
        output.write(f"{args.monitor}[{args.endpoint_index}] -> {args.service}{port}{target} "
                     f"{report['result']} {' '.join(report['reasons'])}\n{report['scope']}\n")
        if "matched_services" in report:
            output.write("Selected Services in render: " +
                         (", ".join(report["matched_services"]) or "(none)") + "\n")
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
