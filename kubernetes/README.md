# ARTEX: detection on Kubernetes (Rancher/RKE2)

> ⚠️ **Use at your own risk.** No warranty and no guarantee of detection. Test in a non-production environment first. See [DISCLAIMER.md](../DISCLAIMER.md).

Nothing here has been executed on a cluster. Apply in this order; each step is independent and reversible.

## 1. Falco rules (runtime detection)

Files: `falco-artex-rules.yaml`, `falco-values-artex.yaml`

```sh
# Check whether Falco already exists and with which values
helm -n falco list
helm -n falco get values falco > /tmp/falco-values-before.yaml   # backup for rollback

helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update
helm upgrade --install falco falcosecurity/falco -n falco --create-namespace \
  -f falco-values-artex.yaml \
  --set-file 'customRules.artex-rules\.yaml=falco-artex-rules.yaml'
```

Validation:
```sh
kubectl -n falco rollout status ds/falco
kubectl -n falco logs ds/falco -c falco | grep -iE 'error|artex' | head    # no "error" while loading rules
# Controlled test on a disposable nginx pod (test namespace)
kubectl -n artex-test run web-test --image=nginx --labels=exposure=internet
kubectl -n artex-test exec web-test -- sh -c 'cat /etc/shadow > /dev/null'   # should raise ARTEX-K8S-03
kubectl -n artex-test delete pod web-test
```
Note: `kubectl exec` spawns the shell from runc, not from nginx. That is why this test validates K8S-03 and not K8S-01.

Rollback:
```sh
helm -n falco upgrade falco falcosecurity/falco -f /tmp/falco-values-before.yaml   # if it already existed
helm -n falco uninstall falco                                                      # if it was installed now
```

| ID | Detects | Loki threshold |
|---|---|---|
| K8S-01 | Shell spawned by a web process | ≥10 distinct commands / 5 min / pod |
| K8S-02 | curl/wget/nc/interpreters under a web process | any |
| K8S-03 | Secret file reads | ≥3 distinct files / 10 min / pod |
| K8S-04 | Web script written by the web server | ≥3 / 10 min / pod |
| K8S-05 | Web script written by the database | any |
| K8S-06 | Egress to webhook.site and similar | any |
| K8S-07 | Reverse shell | any |

Tune `artex_excluded_ns` (CI/build namespaces) and `artex_web_procs` after 48 h of observation.

## 2. Egress NetworkPolicy (containment)

File: `networkpolicy-egress-web.yaml`. Applies only to pods labelled `exposure=internet`.

```sh
# First: check the CoreDNS label and the application's real destinations
kubectl -n kube-system get pods -l k8s-app=kube-dns
kubectl apply -f networkpolicy-egress-web.yaml --dry-run=server
kubectl -n <APP_NAMESPACE> label pod <POD> exposure=internet   # better: label the Deployment
kubectl apply -f networkpolicy-egress-web.yaml
```
Validation: the application keeps responding, and `curl https://webhook.site` from the pod fails.
Rollback: `kubectl delete -f networkpolicy-egress-web.yaml`

## 3. Secrets audit (optional, maintenance window)

File: `audit-policy-secrets.yaml`. Requires restarting `rke2-server` on the control-plane nodes, **one at a time**.
Do it in planned maintenance, separately from these steps. With audit logs in Loki (`{job="kube-audit"}`),
the `ArtexSecretsSweepK8s` alert starts working.

## Tests

There is no Falco in the simulation, so the rules **were not loaded into a Falco engine**. Validate them with `falco -V falco-artex-rules.yaml` (or at DaemonSet start-up).
The YAML was validated, and each rule's output format was tested against the Loki alert regexes (`tests/run_tests.py`).
