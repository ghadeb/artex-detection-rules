# ARTEX: Snort 2.9 e Snort 3

| Pasta | Ficheiros | SIDs |
|---|---|---|
| `snort2/` | `artex.rules`, `artex-iocs.rules` (gerado) | 9100201–9100207, 9100500+, 9101000+ |
| `snort3/` | `artex.rules`, `artex-iocs.rules` (gerado) | 9100301–9100307, 9100500+, 9101000+ |

Deteções iguais às do Suricata: user-agents, rajada 4xx, `/etc/shadow` ou chave privada em resposta,
túnel Chisel, IPs do FBI, DNS e TLS SNI para webhooks/OAST.

## Snort 2.9

```sh
python3 tools/build_iocs.py
sudo cp snort/snort2/artex*.rules /etc/snort/rules/
```
No `snort.conf`:
```
include $RULE_PATH/artex.rules
include $RULE_PATH/artex-iocs.rules
```
Requisitos: `http_inspect_server` com `extended_response_inspection` (regras de resposta) e o preprocessador `ssl` (SNI).
```sh
sudo snort -T -c /etc/snort/snort.conf && sudo systemctl restart snort
```

## Snort 3

```sh
sudo cp snort/snort3/artex*.rules /usr/local/etc/rules/
```
No `snort.lua`:
```lua
ips = { include = RULE_PATH .. '/artex.rules', variables = default_variables }
-- ou acrescentar a uma lista "rules = [[ include ... ]]" já existente, incluindo artex-iocs.rules
```
```sh
snort -c /usr/local/etc/snort/snort.lua -T
```

Rollback: remover os `include` e reiniciar ou recarregar.
Bloqueio (inline): trocar `alert` por `drop` só nas regras afinadas.

## Testes

- **Snort 2.9:** carregamento e deteção validados com o Snort 2.9.20 sobre tráfego simulado (`tests/run_tests.py`).
- **Snort 3:** **não testado** (não há binário Snort 3 nesta simulação). Validar com `snort -T` antes de usar.
