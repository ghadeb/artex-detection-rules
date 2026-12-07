# ARTEX: Suricata 7

| Ficheiro | Conteúdo |
|---|---|
| `artex.rules` | Comportamento (SID 9100101–9100107) |
| `artex-iocs.rules` | Gerado por `tools/build_iocs.py`: IPs do FBI (9101000+), DNS e TLS SNI de webhooks/OAST (9100500+) |

| SID | Deteta | Fase do ataque |
|---|---|---|
| 9100101 / 102 | User-agents `artex-*` e `norma/*` | Reconhecimento |
| 9100103 | 50+ respostas 4xx para o mesmo cliente em 60 s | Acesso inicial |
| 9100104 / 105 | Conteúdo de `/etc/shadow` ou chave privada numa resposta HTTP | Credenciais |
| 9100106 | DCSync (DRSUAPI `DsGetNCChanges`) a partir de uma máquina que não é DC | Movimento lateral |
| 9100107 | Túnel Chisel (WebSocket `chisel-*`) | Comando e controlo |
| 9100500+ | DNS e SNI para webhook.site, OAST, ngrok… | Exfiltração |

## Aplicar

```sh
python3 tools/build_iocs.py                         # depois de preencher iocs/ips.txt
sudo cp suricata/artex*.rules /var/lib/suricata/rules/
```
Em `/etc/suricata/suricata.yaml`:
```yaml
vars:
  address-groups:
    DC_SERVERS: "[<IP_DC1>,<IP_DC2>]"     # obrigatório para o SID 9100106
rule-files:
  - suricata.rules
  - artex.rules
  - artex-iocs.rules
```
Com `suricata-update`: `suricata-update --local /var/lib/suricata/rules/artex.rules --local /var/lib/suricata/rules/artex-iocs.rules`.

Validar e recarregar sem parar o serviço:
```sh
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo suricatasc -c reload-rules
```

As regras estão em `alert`. Para bloquear em modo IPS (NFQ/AF_PACKET inline), trocar `alert` por `drop` só nas regras afinadas.
Rollback: retirar os dois ficheiros de `rule-files` e `reload-rules`.

## Testes

Carregamento e deteção validados com o Suricata 7.0.3 sobre tráfego simulado (`tests/run_tests.py`).
O SID 9100106 (DCSync) só foi validado em sintaxe: não há pcap DCERPC na simulação.
