# ARTEX: Grafana, Loki and Alloy

> ⚠️ **Use at your own risk.** No warranty and no guarantee of detection. Test in a non-production environment first. See [DISCLAIMER.md](../DISCLAIMER.md).

| File | Content |
|---|---|
| `loki-rules-artex.yaml` | 8 alerts: ingress, Check Point, Falco and Kubernetes audit |
| `alloy-checkpoint-syslog.alloy` | Syslog receiver for the Check Point Log Exporter (`{job="checkpoint"}`) |
| `dashboard-artex.json` | Compact dashboard: counters per layer, bars without legend and latest events |

| Alert | Fires on |
|---|---|
| `ArtexUserAgentIngress` | Any `artex-`/`norma/` request on the ingress |
| `ArtexWebBurst` | 100+ distinct paths and 50+ 4xx in one minute from one IP |
| `ArtexCheckPointDetection` | Check Point IPS, FBI feed or rate-limit hits |
| `ArtexShellBurstPod` | 10+ distinct commands spawned by a web process in 5 min |
| `ArtexSecretSweepPod` | 3+ secret files read in 10 min |
| `ArtexWebShellsPod` | 3+ web scripts written in 10 min |
| `ArtexCriticalEventPod` | Falco K8S-02, 05, 06 or 07 (any occurrence) |
| `ArtexSecretsSweepK8s` | Same identity reading Secrets in 3+ namespaces in 10 min |

## Apply

1. **Adjust the selectors** at the top of `loki-rules-artex.yaml` to the real labels (ingress, falcosidekick, audit).
2. Validate the LogQL syntax:
   ```sh
   lokitool rules lint grafana/loki-rules-artex.yaml
   ```
3. Load into the Loki ruler. Two options:
   - File: copy into the ruler directory (`ruler.storage.local.directory/<tenant>/`), via ConfigMap.
   - API: `lokitool rules sync --address=http://<LOKI> --id=<TENANT> grafana/loki-rules-artex.yaml`
4. Alloy: merge `alloy-checkpoint-syslog.alloy` into the existing configuration, expose 1514/TCP only to the Check Point Log Server and reload.
5. Dashboard: Dashboards > New > Import > `dashboard-artex.json`, then choose the Loki datasource.

Rollback: `lokitool rules delete --address=... --id=... artex-ingress` (and the same for the other groups). Remove the Alloy block and delete the dashboard.

## Tests

There is no LogQL linter in the simulation, so the LogQL syntax **was not validated**: run `lokitool rules lint` before use.
What was tested logically (Python, `tests/run_tests.py`):
- the alert regexes extract `pod`, `cmd`, `file` and `id` from the exact output of the Falco rules;
- the `ArtexShellBurstPod`, `ArtexSecretSweepPod` and `ArtexWebBurst` thresholds fire on bursts and do not fire on normal browsing.
