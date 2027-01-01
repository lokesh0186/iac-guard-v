# IaC-Guard-V 1.1.0

## Check a ServiceMonitor against a rendered Service

Use `iac-guard-monitor-link` when the question is whether one specific ServiceMonitor
selects a named TCP port on one intended Service before relabeling. This works
even when a controller applies pod labels at runtime. It reads a single UTF-8
YAML stream on stdin. No scanner, network access or cluster credentials are needed.

For example, run this against a trusted local chart, replacing the three
identifiers with values from your deployment. Check the renderer's exit status
before passing its output to the CLI.

```bash
helm template demo ./chart --namespace app > render.yaml &&
iac-guard-monitor-link --default-namespace app \
  --monitor observability/demo --service app/demo \
  --port metrics --endpoint-index 0 --scheme https \
  --format json < render.yaml
```

Supply the complete render for the intended release. Name both objects explicitly
as `namespace/name`. The required default namespace applies only to resources
without `metadata.namespace`. The verifier uses only `monitoring.coreos.com/v1`
ServiceMonitors and core `v1` Services. It lists matching Services in the input
even when more than one matches. An extra match does not invalidate a requested
pair or prove that inventory is complete.

- Namespace selection supports the monitor's own namespace, `matchNames` or
  `any: true`. Label selection uses `matchLabels` and `matchExpressions`.
- Endpoint numbering starts at zero. The selected endpoint must name a port.
  That name must equal `--port` and resolve to a TCP Service port.
- Supply `--scheme http` or `--scheme https` to check the declared scrape scheme.
  An omitted scheme defaults to HTTP, including when the port is named `https`.
  Omitting the flag disables the scheme comparison.
- JSON reports use `monitor-link-v1`. They include the SHA-256 of the input,
  one-based document positions, the selected names, observed port, effective
  scheme, matching Service identities and failure reasons where available.

| Exit | Meaning |
| --- | --- |
| 0 | MATCH for the requested link |
| 1 | MISMATCH, with one or more specific reasons |
| 2 | Invalid request or unsupported input, diagnostic on stderr |
| 3 | NOT_EVALUATED when an object is absent, or cancellation on stderr |
| 4 | Internal error |

Input limits are 8 MiB, 2,048 documents, depth 64 and 200,000 YAML nodes.
Expand List objects first. Duplicate Service or monitor identities, duplicate
mapping keys, aliases, merge keys, ambiguous port names and selected endpoints
with `targetPort` are rejected. Use schema-valid manifests. This command
checks only fields needed for the requested relationship and skips unrelated
resource kinds. Keep manifests and reports in trusted storage.

This is a separate diagnostic. It cannot prove workload resolution, listener
behavior, authorization, certificate trust, relabeling outcomes or a live scrape.
It never replaces a failed or inconclusive `verify` verdict. All 18 native
properties, existing contract schemas and scanner support remain unchanged.
