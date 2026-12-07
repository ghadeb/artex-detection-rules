# ARTEX: Cisco

| Pasta | Plataforma | Ficheiros |
|---|---|---|
| `asa/` | Cisco ASA 9.x | `artex-asa.cfg` (inspeção HTTP, ACL, threat-detection) e `artex-iocs.cfg` (gerado: object-groups) |
| `ftd/` | Cisco Secure Firewall (FTD) com FMC, Snort 3 | `artex-ftd-local.rules` e `artex-iocs.rules` (gerado). SID ≥ 1000000, como o FMC exige |

## ASA

1. `python3 tools/build_iocs.py` (depois de preencher `iocs/ips.txt`).
2. Backup: `show running-config | redirect disk0:/pre-artex.cfg`.
3. Em `configure terminal`, colar primeiro `asa/artex-iocs.cfg` e depois `asa/artex-asa.cfg`, já com os `<...>` substituídos.
4. Validar:
   ```
   show service-policy inspect http
   show access-list <ACL_OUTSIDE_IN> | include ARTEX
   show threat-detection scanning-threat
   ```
5. Teste a partir de uma máquina autorizada: `curl -A "artex-auth-pentest" http://<VIP_TESTE>/`, e depois `show logging | include ARTEX`.

Notas:
- A inspeção HTTP do ASA só vê tráfego HTTP em claro.
- Os objetos FQDN do ASA resolvem só o nome exato (`webhook.site`), não os subdomínios (`x.webhook.site`). Para isso é preciso DNS filtering ou o FTD.
- Se a `global_policy` já usa `inspect http <mapa>`, junte as classes ARTEX a esse mapa em vez de o substituir.
- Rollback: secção no fim de `artex-asa.cfg`.

## FTD (FMC)

1. FMC > Objects > Intrusion Rules > Upload Snort 3 Rules > `ftd/artex-ftd-local.rules` (e `artex-iocs.rules`, se tiver IPs).
2. Policies > Intrusion > (política Snort 3 em uso) > Group Overrides > *Local Rules* > ativar com a ação **Alert**.
3. Deploy para os dispositivos. Validar em Analysis > Intrusions > Events, filtrando a mensagem `ARTEX`.
4. Para os IPs, também se pode usar Security Intelligence (Objects > Security Intelligence > Network Lists and Feeds) com `fortigate/feeds/artex_ips.txt`, que é uma lista simples, servida por HTTPS interno.

Passar a **Drop** só depois de afinado. Rollback: desativar as regras locais e fazer deploy.

## Testes

- **ASA:** as regex foram testadas em lógica (Python) contra user-agents maliciosos e legítimos. Não houve ASA real.
- **FTD:** as regras são as de `snort/snort3` com SID renumerado. Não foram testadas em Snort 3 nem no FMC.
