# ARTEX: Grafana, Loki e Alloy

| Ficheiro | Conteúdo |
|---|---|
| `loki-rules-artex.yaml` | 8 alertas: ingress, Check Point, Falco e auditoria Kubernetes |
| `alloy-checkpoint-syslog.alloy` | Recetor syslog para o Log Exporter da Check Point (`{job="checkpoint"}`) |
| `dashboard-artex.json` | Dashboard compacto: contadores por camada, barras sem legenda e últimos eventos |

## Aplicar

1. **Ajustar os seletores** no topo de `loki-rules-artex.yaml` às labels reais (ingress, falcosidekick, auditoria).
2. Validar a sintaxe LogQL:
   ```sh
   lokitool rules lint grafana/loki-rules-artex.yaml
   ```
3. Carregar no Loki ruler. Duas opções:
   - Ficheiro: copiar para o diretório do ruler (`ruler.storage.local.directory/<tenant>/`), via ConfigMap.
   - API: `lokitool rules sync --address=http://<LOKI> --id=<TENANT> grafana/loki-rules-artex.yaml`
4. Alloy: juntar `alloy-checkpoint-syslog.alloy` à configuração existente, expor 1514/TCP só para o Log Server Check Point e recarregar.
5. Dashboard: Dashboards > New > Import > `dashboard-artex.json`, e escolher a datasource Loki.

Rollback: `lokitool rules delete --address=... --id=... artex-ingress` (e o mesmo para os outros grupos). Retirar o bloco do Alloy e apagar o dashboard.

## Testes

Não há linter LogQL nesta simulação, por isso a sintaxe LogQL **não foi validada**: corra o `lokitool rules lint` antes de usar.
O que foi testado em lógica (Python, `tests/run_tests.py`):
- as regex dos alertas extraem `pod`, `cmd`, `ficheiro` e `id` do output exato das regras Falco;
- os limiares de `ArtexShellRajadaPod`, `ArtexVarrimentoSegredosPod` e `ArtexRajadaWeb` disparam com rajadas e não disparam com navegação normal.
