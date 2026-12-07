# ARTEX: deteção na Check Point R82 (Maestro)

Nada disto foi executado. São procedimentos para rever e aplicar numa janela autorizada.
Ordem: 1 → 5. Cada passo começa em modo **Detect/Notify** e só passa a bloquear depois de
revisto o volume de alertas.

## 0. Pré-requisitos e contexto

| Item | Verificar |
|---|---|
| Versão/Take | `cpinfo -y all` na gestão e no SMO (o comportamento depende do Take instalado) |
| Contexto Maestro | Comandos de gateway no **SMO**, em Expert. Leituras em todos os SGMs com `g_all` |
| Blades | IPS ativo (passo 1); Anti-Bot ou Anti-Virus ativo (passo 2: os feeds IOC usam estas blades) |
| HTTPS | As assinaturas para 443 só atuam com HTTPS Inspection inbound para os servidores publicados |
| Backup | `fw samp get > /home/admin/samp_antes_$(date +%F).txt` antes do passo 3 |

## 1. Assinaturas IPS (user-agents ARTEX)

Ficheiro: `artex-checkpoint-ips.rules` (4 regras, sid 9100001–9100004).

1. SmartConsole > Security Policies > Threat Prevention > Custom Policy Tools > IPS Protections.
2. Actions > Snort Protections > Import Snort rules > escolher `artex-checkpoint-ips.rules`.
3. Confirmar que aparecem 4 proteções com o nome começado por **"Snort imported"**.
   Se faltar alguma: `$FWDIR/log/SnortConvertor.elg` na gestão, procurar `Failed to convert rule`.
4. No perfil de Threat Prevention aplicável, colocar as 4 proteções em **Detect**.
5. Publicar e instalar a política de Threat Prevention no Security Group.

Validação (a partir de uma máquina de teste autorizada, contra um servidor publicado em HTTP):
```sh
curl -s -o /dev/null -A "artex-auth-pentest" http://<SERVIDOR_TESTE>/
```
Logs & Monitor: `blade:IPS "ARTEX"` deve mostrar um log com a proteção "Snort imported ARTEX - user-agent artex- (HTTP)".

Rollback: no perfil, colocar as proteções em Inactive e reinstalar; ou apagar as proteções "Snort imported ARTEX*" e publicar/instalar.

Fonte: R82 Threat Prevention Admin Guide, pp. 165–166, 175–179.

## 2. Feed de IOCs do FBI (102 IPs)

1. Colocar os IPs do aviso do FBI (IC3, 5 dez. 2026) em `iocs/ips.txt` (raiz do repositório), um por linha.
2. Gerar o feed (só IPv4, porque o tipo `IP` do CSV Check Point é IPv4):
   ```sh
   python3 tools/build_iocs.py      # escreve checkpoint/generated/artex_ioc_feed.csv
   ```
3. Publicar o CSV num servidor HTTPS interno que os SGMs alcancem. Assim evita copiar o ficheiro para
   cada SGM. Com `local_file`, o ficheiro tem de existir em `/home/...` em **todos** os SGMs.
4. No SMO, em Expert, testar primeiro:
   ```sh
   ioc_feeds add --feed_name artex_fbi --transport https --resource "https://<SERVIDOR_INTERNO>/artex_ioc_feed.csv" --test true
   ```
5. Se o teste não der erros, adicionar em Detect:
   ```sh
   ioc_feeds add --feed_name artex_fbi --transport https --resource "https://<SERVIDOR_INTERNO>/artex_ioc_feed.csv" --feed_action Detect
   ioc_feeds push
   ```
6. Verificar em todos os SGMs: `g_all ioc_feeds show`.

Revalidar a lista antes de passar a Prevent, porque o FBI avisa que os IPs cloud são reatribuídos.
Rollback: `ioc_feeds delete --feed_name artex_fbi`

Fonte: R82 Threat Prevention Admin Guide, pp. 420–425, 429.

## 3. Rate limiting contra rajadas à velocidade de máquina

Começar com **notify** (`-a n`), que só gera logs e deixa o tráfego passar. Os limiares são pontos de partida:
medir primeiro o pico legítimo por origem durante 7 dias.

```sh
# Novas ligações por origem, para os VIPs web publicados (notify, 24 h)
fw samp add -a n -l r -t 86400 -n "ARTEX-burst-notify" quota service 6/80,6/443 destination cidr:<REDE_VIPS_WEB>/<PREFIXO> new-conn-rate 50 track source flush true

# Confirmar em todos os SGMs (o sam_policy.db é sincronizado no Security Group)
g_all fw samp get
```

Quando o volume estiver afinado, criar a regra equivalente com `-a d` e apagar a de notify.
Atenção: ao passar a drop, o gateway descarta **todos** os pacotes da regra até ao fim do segundo em que o
limite foi ultrapassado (CLI Reference, p. 313).

Rollback:
```sh
fw samp get                       # obter o uid da regra
fw samp del '<UID_DA_REGRA>'
```

Fonte: R82 CLI Reference Guide, pp. 309–316, 324. Scalable Platforms Admin Guide, p. 544 (sincronização do `sam_policy.db`).

## 4. Restringir a saída dos servidores web (Access Control)

O ARTEX usa serviços de webhook e de partilha de ficheiros para receber scripts e devolver resultados.
O mais robusto é a **lista de permissões** de saída para as redes dos servidores web e DMZ:

| # | Origem | Destino | Serviço | Ação | Track |
|---|---|---|---|---|---|
| 1 | Rede_Web_DMZ | Destinos necessários (updates, APIs, DNS interno) | específico | Accept | Log |
| 2 | Rede_Web_DMZ | Any | Any | **Drop** | **Alert** |

Antes do Drop, criar a regra 2 com Accept + Log durante 7 dias e listar os destinos reais em Logs & Monitor.
Rollback: desativar a regra 2 e reinstalar.

## 5. Exportar logs para o Grafana (Loki)

Na Management/Log Server (não no gateway):
```sh
cp_log_export add name grafana-loki target-server <IP_RECETOR_SYSLOG> target-port 1514 protocol tcp format syslog --apply-now
cp_log_export status name grafana-loki
```
O recetor é o Grafana Alloy (`loki.source.syslog`, configuração em `../grafana/alloy-checkpoint-syslog.alloy`).
Os alertas em `../grafana/loki-rules-artex.yaml` usam `{job="checkpoint"}`.

Rollback: `cp_log_export delete name grafana-loki --apply-now`

Fonte: R82 CLI Reference Guide, pp. 84–97 (`format {generic|cef|json|leef|logrhythm|rsa|splunk|syslog}`).

## Pesquisas úteis em Logs & Monitor

| Objetivo | Query |
|---|---|
| Deteções das assinaturas | `blade:IPS "ARTEX"` |
| Feed do FBI | `"artex_fbi"` |
| Rate limiting | `"ARTEX-burst-notify"` |
| Qualquer referência a user-agents | `artex OR "norma/"` (texto livre, depende de HTTPS Inspection para 443) |

## Testes

As assinaturas são Snort 2.9 e foram testadas com o Snort 2.9.20 sobre tráfego simulado (`tests/run_tests.py`). O Snort não reproduz o motor IPS da Check Point: confirmar no gateway com o passo de validação acima.
