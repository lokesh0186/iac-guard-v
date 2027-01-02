# IaC-Guard-V 1.2.0

## Check the container behind a ServiceMonitor

The [Prometheus Operator Endpoint API](https://prometheus-operator.dev/docs/api-reference/api/#endpoint)
uses `port` for a named Service port and `targetPort` for a declared port on
a Pod selected by that Service. The Service itself also has a
[`targetPort` field](https://kubernetes.io/docs/concepts/services-networking/service/#port-definitions).
The two target references can use different names or numbers.

In 1.2.0, add `--workload`, `--container` and `--container-port` together
to `iac-guard-monitor-link`. Choose expected identities independently of the
rendered YAML. Start with a trusted, complete render for one release.

### cert-manager webhook

For this [cert-manager revision](https://github.com/cert-manager/cert-manager/tree/a89c5c202a702d24f822366f2fefb1f5f9855482)
use a clean, disposable checkout. Run `helm dependency build deploy/charts/cert-manager`
to fetch the chart dependency first. Run the following from the repository root.

```bash
helm template sample deploy/charts/cert-manager --namespace observability \
  --api-versions monitoring.coreos.com/v1 \
  --api-versions monitoring.coreos.com/v1/ServiceMonitor \
  --set prometheus.servicemonitor.enabled=true > cert-render.yaml &&
iac-guard-monitor-link --default-namespace observability \
  --monitor observability/sample-cert-manager \
  --service observability/sample-cert-manager-webhook --port metrics \
  --workload Deployment/observability/sample-cert-manager-webhook \
  --container cert-manager-webhook --container-port 9402 \
  --format json < cert-render.yaml
```

The monitor targets `http-metrics`. The webhook Service calls its port
`metrics` and forwards to `http-metrics` on the webhook container.
The expected result is `MATCH`. Changing only the expected number to 9403
produces `CONTAINER_PORT_ABSENT`. One monitor selects several Services here.
Each call verifies only the requested Service and template.

### Traefik without a separate metrics Service

From the [Traefik chart checkout](https://github.com/traefik/traefik-helm-chart/tree/0941a4745223d155a987fe9dd53de065d4b52708),
enable the monitor and keep the dedicated metrics Service disabled.

```bash
helm template sample traefik --namespace observability \
  --api-versions monitoring.coreos.com/v1 \
  --api-versions monitoring.coreos.com/v1/ServiceMonitor \
  --set metrics.prometheus.serviceMonitor.enabled=true > traefik-render.yaml &&
iac-guard-monitor-link --default-namespace observability \
  --monitor observability/sample-traefik --service observability/sample-traefik \
  --workload Deployment/observability/sample-traefik \
  --container sample-traefik --container-port 9100 \
  --format json < traefik-render.yaml
```

Here the monitor targets the container port `metrics`. No forwarding claim
is made about a Service port. To also check forwarding with the dedicated
metrics Service enabled, render with `--set metrics.prometheus.service.enabled=true`
and use `--service observability/sample-traefik-metrics --port metrics`.

## Reading a result

- The existing [Service-only mode](RELEASE_NOTES_1_1_0.md) stays on
  `monitor-link-v1`. It requires `--port` and rejects monitor `targetPort`.
- Workload mode emits `monitor-container-link-v1`. It checks monitor namespace
  selection and labels, Service selector against Pod template labels in the
  Service namespace, and one unambiguous regular TCP container port. It
  records document positions, input SHA-256 and the observed target references.
- A monitor `port` requires `--port`. A monitor `targetPort` may name a container
  port or give its integer number. In that case `--port` is optional and adds a
  separate requirement that the named TCP Service port forwards to the same
  declaration. A missing Service target defaults to the Service port number.
  A forwarding mismatch alone does not establish a failed scrape.
- Use `--endpoint-index` to select a zero-based endpoint and `--scheme` to
  compare the expected scheme. An absent scheme defaults to HTTP.
- Exit 0 means match, 1 means mismatch, 2 means invalid or unsupported input,
  3 means a missing requested object or cancellation, and 4 means an internal error.

## Limits

Use schema-valid YAML within the [existing input limits](RELEASE_NOTES_1_1_0.md).
Workload mode supports apps/v1 Deployment, DaemonSet and StatefulSet templates.
It rejects selectorless or ExternalName Services, explicit forwarding checks
on headless Services, init container ports, duplicate port names, repeated
declarations of the requested number and endpoints specifying both port fields.
The operator gives `port` precedence in that last case.

A match covers a single static path before relabeling. Runtime label changes,
extra selected workloads, live discovery, listener state, TLS and scrape
success remain outside the check. The 18 native properties and scanner
qualification boundaries are unchanged.
