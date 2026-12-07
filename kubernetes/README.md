# ARTEX: deteção no Kubernetes (Rancher/RKE2)

Nada disto foi executado no cluster. Aplicar por esta ordem; cada passo é independente e reversível.

## 1. Regras Falco (deteção em tempo de execução)

Ficheiros: `falco-artex-rules.yaml`, `falco-values-artex.yaml`

```sh
# Ver se o Falco já existe e com que valores
helm -n falco list
helm -n falco get values falco > /tmp/falco-values-antes.yaml   # backup para rollback

helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update
helm upgrade --install falco falcosecurity/falco -n falco --create-namespace \
  -f falco-values-artex.yaml \
  --set-file 'customRules.artex-rules\.yaml=falco-artex-rules.yaml'
```

Validação:
```sh
kubectl -n falco rollout status ds/falco
kubectl -n falco logs ds/falco -c falco | grep -iE 'error|artex' | head    # sem "error" ao carregar regras
# Teste controlado num pod descartável de nginx (namespace de teste)
kubectl -n artex-teste run web-teste --image=nginx --labels=exposicao=internet
kubectl -n artex-teste exec web-teste -- sh -c 'cat /etc/shadow > /dev/null'   # deve gerar ARTEX-K8S-03
kubectl -n artex-teste delete pod web-teste
```
Nota: o `kubectl exec` lança o shell a partir do runc, não do nginx. Por isso o teste valida a K8S-03 e não a K8S-01.

Rollback:
```sh
helm -n falco upgrade falco falcosecurity/falco -f /tmp/falco-values-antes.yaml   # se já existia
helm -n falco uninstall falco                                                     # se foi instalado agora
```

| ID | O que deteta | Limiar no Loki |
|---|---|---|
| K8S-01 | Shell lançado por processo web | ≥10 comandos distintos / 5 min / pod |
| K8S-02 | curl/wget/nc/interpretadores sob processo web | qualquer |
| K8S-03 | Leitura de ficheiros de segredos | ≥3 ficheiros distintos / 10 min / pod |
| K8S-04 | Script web escrito pelo servidor web | ≥3 / 10 min / pod |
| K8S-05 | Script web escrito pela base de dados | qualquer |
| K8S-06 | Saída para webhook.site e semelhantes | qualquer |
| K8S-07 | Reverse shell | qualquer |

Afinar `artex_ns_excluidos` (namespaces de CI/build) e `artex_web_procs` depois de 48 h de observação.

## 2. NetworkPolicy de saída (contenção)

Ficheiro: `networkpolicy-egress-web.yaml`. Aplica-se só a pods com `exposicao=internet`.

```sh
# Antes: confirmar a label do CoreDNS e os destinos reais da aplicação
kubectl -n kube-system get pods -l k8s-app=kube-dns
kubectl apply -f networkpolicy-egress-web.yaml --dry-run=server
kubectl -n <NAMESPACE_APLICACAO> label pod <POD> exposicao=internet   # melhor: label no Deployment
kubectl apply -f networkpolicy-egress-web.yaml
```
Validação: a aplicação continua a responder, e `curl https://webhook.site` a partir do pod falha.
Rollback: `kubectl delete -f networkpolicy-egress-web.yaml`

## 3. Auditoria de Secrets (opcional, janela de manutenção)

Ficheiro: `audit-policy-secrets.yaml`. Exige reiniciar o `rke2-server` nos nós de controlo, **um de cada vez**.
Fazer em manutenção planeada, separada destes passos. Com os logs de auditoria no Loki (`{job="kube-audit"}`),
a regra `ArtexVarrimentoSecretsK8s` passa a funcionar.

## Testes

Não há Falco nesta simulação, por isso as regras **não foram carregadas num motor Falco**. Valide-as com `falco -V falco-artex-rules.yaml` (ou no arranque do DaemonSet).
O YAML foi validado, e o formato do output de cada regra foi testado contra as regex dos alertas Loki (`tests/run_tests.py`).
