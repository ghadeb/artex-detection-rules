# Resultados da simulação

| Motor | Cenário | Resultado | Detalhe |
|---|---|---|---|
| suricata | carregar regras (-T) | ✅ | todas as regras carregadas |
| suricata | 01_ua_artex | ✅ | esperado [9100101], obtido [9100101] |
| suricata | 02_ua_norma | ✅ | esperado [9100102], obtido [9100102] |
| suricata | 03_burst_4xx | ✅ | esperado [9100103], obtido [9100103] |
| suricata | 04_shadow_resp | ✅ | esperado [9100104], obtido [9100104] |
| suricata | 05_privkey_resp | ✅ | esperado [9100105], obtido [9100105] |
| suricata | 06_chisel | ✅ | esperado [9100107], obtido [9100107] |
| suricata | 07_dns_webhook | ✅ | esperado [9100500], obtido [9100500] |
| suricata | 08_tls_sni_webhook | ✅ | esperado [9100501], obtido [9100501] |
| suricata | 09_ioc_ip | ✅ | esperado [9101000, 9101001], obtido [9101000, 9101001] |
| suricata | 90_benign_browsing | ✅ | esperado -, obtido - |
| suricata | 91_benign_dns | ✅ | esperado -, obtido - |
| suricata | 92_benign_tls | ✅ | esperado -, obtido - |
| suricata | 93_ua_lookalike | ✅ | esperado -, obtido - |
| snort2 | carregar regras (-T) | ✅ | todas as regras carregadas |
| snort2+checkpoint | 01_ua_artex | ✅ | esperado [9100001, 9100201], obtido [9100001, 9100201] |
| snort2+checkpoint | 02_ua_norma | ✅ | esperado [9100003, 9100202], obtido [9100003, 9100202] |
| snort2+checkpoint | 03_burst_4xx | ✅ | esperado [9100203], obtido [9100203] |
| snort2+checkpoint | 04_shadow_resp | ✅ | esperado [9100204], obtido [9100204] |
| snort2+checkpoint | 05_privkey_resp | ✅ | esperado [9100205], obtido [9100205] |
| snort2+checkpoint | 06_chisel | ✅ | esperado [9100207], obtido [9100207] |
| snort2+checkpoint | 07_dns_webhook | ✅ | esperado [9100500], obtido [9100500] |
| snort2+checkpoint | 08_tls_sni_webhook | ✅ | esperado [9100501], obtido [9100501] |
| snort2+checkpoint | 09_ioc_ip | ✅ | esperado [9101000, 9101001], obtido [9101000, 9101001] |
| snort2+checkpoint | 90_benign_browsing | ✅ | esperado -, obtido - |
| snort2+checkpoint | 91_benign_dns | ✅ | esperado -, obtido - |
| snort2+checkpoint | 92_benign_tls | ✅ | esperado -, obtido - |
| snort2+checkpoint | 93_ua_lookalike | ✅ | esperado -, obtido - |
| cisco-asa (lógica) | UA 'artex-auth-pentest' | ✅ | esperado True, obtido True |
| cisco-asa (lógica) | UA 'artex-enrich/1.0' | ✅ | esperado True, obtido True |
| cisco-asa (lógica) | UA 'ARTEX-Enrich/2' | ✅ | esperado True, obtido True |
| cisco-asa (lógica) | UA 'norma/0.3' | ✅ | esperado True, obtido True |
| cisco-asa (lógica) | UA 'Mozilla/5.0 (compatible; nartex-crawler/1.0)' | ✅ | esperado False, obtido False |
| cisco-asa (lógica) | UA 'Mozilla/5.0 Chrome/131' | ✅ | esperado False, obtido False |
| cisco-asa (lógica) | UA 'normal-agent/1.0' | ✅ | esperado False, obtido False |
| fortigate (lógica) | UA 'artex-auth-pentest' | ✅ | esperado True, obtido True |
| fortigate (lógica) | UA 'artex-enrich/1.0' | ✅ | esperado True, obtido True |
| fortigate (lógica) | UA 'ARTEX-Enrich/2' | ✅ | esperado True, obtido True |
| fortigate (lógica) | UA 'norma/0.3' | ✅ | esperado True, obtido True |
| fortigate (lógica) | UA 'Mozilla/5.0 (compatible; nartex-crawler/1.0)' | ✅ | esperado False, obtido False |
| fortigate (lógica) | UA 'Mozilla/5.0 Chrome/131' | ✅ | esperado False, obtido False |
| fortigate (lógica) | UA 'normal-agent/1.0' | ✅ | esperado False, obtido False |
| loki+falco (lógica) | K8S-01 rajada 12 cmds -> ArtexShellRajadaPod | ✅ | 12 comandos distintos extraídos |
| loki+falco (lógica) | K8S-01 3 cmds repetidos -> sem alerta | ✅ | 3 comandos distintos |
| loki+falco (lógica) | K8S-03 3 segredos -> ArtexVarrimentoSegredosPod | ✅ | 3 ficheiros extraídos |
| loki+falco (lógica) | ARTEX-K8S-02 -> ArtexEventoCriticoPod | ✅ | extraído {'id': 'ARTEX-K8S-02', 'pod': 'web-7d9f'} |
| loki+falco (lógica) | ARTEX-K8S-05 -> ArtexEventoCriticoPod | ✅ | extraído {'id': 'ARTEX-K8S-05', 'pod': 'web-7d9f'} |
| loki+falco (lógica) | ARTEX-K8S-06 -> ArtexEventoCriticoPod | ✅ | extraído {'id': 'ARTEX-K8S-06', 'pod': 'web-7d9f'} |
| loki+falco (lógica) | ARTEX-K8S-07 -> ArtexEventoCriticoPod | ✅ | extraído {'id': 'ARTEX-K8S-07', 'pod': 'web-7d9f'} |
| loki (lógica) | ArtexRajadaWeb: 120 caminhos 404 num minuto | ✅ | 120 caminhos, 120 4xx, alerta=True |
| loki (lógica) | ArtexRajadaWeb: 60 páginas 200 (navegação) | ✅ | 60 caminhos, 0 4xx, alerta=False |

**51/51 verificações passaram.**
