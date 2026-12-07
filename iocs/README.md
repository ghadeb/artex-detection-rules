# IoC: fonte única

| Ficheiro | Conteúdo |
|---|---|
| `ips.txt` | IPs do aviso do FBI (I-120526-PSA). **Vazio**: preencher a partir do aviso oficial |
| `domains.txt` | Serviços de webhook/OAST usados para receber scripts e devolver resultados (dupla utilização) |
| `user-agents.txt` | User-agents por omissão do ARTEX (referência; já estão nas regras) |

Depois de alterar, correr na raiz do repositório:
```sh
python3 tools/build_iocs.py
```
Isto gera os ficheiros de cada plataforma: Check Point, Suricata, Snort 2/3, Cisco ASA/FTD e FortiGate.
Os IPs cloud são reatribuídos: revalide a lista antes de passar a bloqueio.
