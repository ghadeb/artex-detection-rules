# ARTEX: regras de deteção multi-plataforma

Regras, IoC e procedimentos para detetar a framework de ataque ARTEX. As fontes são o alerta FLASH do FBI (13/11/2026),
o aviso público do FBI I-120526-PSA (05/12/2026), o guia da Microsoft (25/11/2026), a CrowdStrike (VAPOR PANDA) e a NebuSec (ArtexPot).

**Tudo começa em modo de deteção.** Só passar a bloqueio depois de ~7 dias sem falsos positivos.

## Estrutura

| Pasta | Sistema | Como aplicar |
|---|---|---|
| [`checkpoint/`](checkpoint/README.md) | Check Point R82 (Maestro): IPS Snort, feed IoC, rate limiting, Log Exporter | `checkpoint/README.md` |
| [`cisco/`](cisco/README.md) | Cisco ASA 9.x e Cisco Secure Firewall (FTD/FMC, Snort 3) | `cisco/README.md` |
| [`fortigate/`](fortigate/README.md) | FortiGate (FortiOS 7.x): IPS custom, threat feeds, DNS filter | `fortigate/README.md` |
| [`snort/`](snort/README.md) | Snort 2.9 e Snort 3 | `snort/README.md` |
| [`suricata/`](suricata/README.md) | Suricata 7 | `suricata/README.md` |
| [`kubernetes/`](kubernetes/README.md) | Falco, NetworkPolicy e auditoria (Rancher/RKE2) | `kubernetes/README.md` |
| [`grafana/`](grafana/README.md) | Alertas Loki, recetor Alloy e dashboard | `grafana/README.md` |
| [`iocs/`](iocs/README.md) | Fonte única de IPs, domínios e user-agents | `iocs/README.md` |
| `tools/build_iocs.py` | Gera os IoC de cada plataforma a partir de `iocs/` | `python3 tools/build_iocs.py` |
| `tests/` | Simulação com tráfego sintético | `python3 tests/run_tests.py` |

## Cobertura por fase do ataque

| Fase | Check Point | Cisco | FortiGate | Snort/Suricata | Kubernetes | Grafana |
|---|---|---|---|---|---|---|
| Reconhecimento (user-agents, IPs FBI) | ✅ | ✅ | ✅ | ✅ | | ✅ |
| Acesso inicial (rajadas) | ✅ rate limit | ✅ threat-detection | | ✅ 4xx | | ✅ |
| Execução (web shells, shells) | | | | | ✅ Falco | ✅ |
| Credenciais (segredos, DCSync) | | ✅ FTD | ✅ shadow | ✅ | ✅ Falco + auditoria | ✅ |
| C2 e exfiltração (webhooks, Chisel) | ✅ regra de saída | ✅ | ✅ DNS filter | ✅ DNS/SNI | ✅ Falco + NetworkPolicy | ✅ |

## Simulação

`tests/run_tests.py` gera pcaps sintéticos e verifica o que dispara: 9 cenários de ataque e 4 de tráfego legítimo, mais testes de lógica.
Resultado atual: **51/51**. Detalhe em [`tests/RESULTS.md`](tests/RESULTS.md).

| Motor | Tipo de teste |
|---|---|
| Suricata 7.0.3 | Motor real sobre pcaps |
| Snort 2.9.20 (inclui as assinaturas Check Point) | Motor real sobre pcaps |
| Cisco ASA, FortiGate | Lógica dos padrões em Python (sem equipamento) |
| Loki + Falco | Lógica: regex e limiares em Python |
| Snort 3, FTD, Falco (motor), LogQL (sintaxe) | **Não testados**: validar com `snort -T`, deploy FMC, `falco -V` e `lokitool rules lint` |

Requisitos: `apt install suricata snort` e `pip install scapy pyyaml`.

## Avisos

- Os user-agents e os IPs são fáceis de mudar. As deteções de comportamento são as mais duradouras.
- Os domínios em `iocs/domains.txt` são serviços legítimos de dupla utilização: bloquear só a saída de servidores.
- Nenhuma regra foi aplicada em produção a partir deste repositório.

Autor: Nelson Neves (nneves@takesignal.com) | Actualizado a 7 de Dezembro de 2026
