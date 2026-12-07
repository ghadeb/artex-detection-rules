# ARTEX: FortiGate (FortiOS 7.x)

| Ficheiro | Conteúdo |
|---|---|
| `artex-fortios.conf` | Assinaturas IPS personalizadas, sensor IPS, external-resources, política para os IPs do FBI e perfil DNS filter |
| `feeds/artex_ips.txt` | Gerado: lista simples de IPs para o external-resource `address` |
| `feeds/artex_domains.txt` | Gerado: domínios de webhook/OAST para o external-resource `domain` |

## Aplicar

1. `python3 tools/build_iocs.py` e publicar `feeds/*.txt` num servidor HTTPS interno que o FortiGate alcance.
2. Backup: `execute backup config ftp|tftp|usb ...` ou System > Configuration > Backup.
3. Colar `artex-fortios.conf` na CLI, um bloco de cada vez, com os `<...>` substituídos:
   - os IDs das assinaturas veem-se com `show ips custom`;
   - a categoria externa do DNS filter vê-se em Security Fabric > External Connectors.
4. Aplicar o sensor `ARTEX-sensor` à política dos VIPs web e o perfil `ARTEX-DMZ-dns` à política de saída da DMZ.
5. A política `ARTEX-FBI-IOC-IN` é criada **desativada**: mova-a para o topo, reveja-a e só então ative-a.

## Validar

```
diagnose ips signature list | grep ARTEX
diagnose sys external-resource stats
execute log filter category 4      (UTM/IPS)  ->  execute log display
```
Teste autorizado: `curl -A "artex-auth-pentest" http://<VIP_TESTE>/` deve gerar um log IPS `ARTEX.UserAgent.artex`.
Para HTTPS, o sensor só vê os cabeçalhos com inspeção SSL deep (inbound).

## Fase 2 (bloqueio)

No sensor, `set action block`. No DNS filter, `set action block`. Na política dos IPs do FBI, `set status enable`.

## Rollback

```
config firewall policy ; delete <id ARTEX-FBI-IOC-IN> ; end
config ips sensor ; delete "ARTEX-sensor" ; end          (depois de o retirar das políticas)
config dnsfilter profile ; delete "ARTEX-DMZ-dns" ; end
config system external-resource ; delete "ARTEX_FBI_IPS" ; delete "ARTEX_EXFIL_DOMAINS" ; end
config ips custom ; delete "ARTEX.UserAgent.artex" ; delete "ARTEX.UserAgent.norma" ; delete "ARTEX.Chisel.WebSocket" ; delete "ARTEX.Shadow.Response" ; end
```

## Testes

Os padrões das assinaturas foram testados em lógica (Python) contra user-agents maliciosos e legítimos. Não houve FortiGate real.
Confirme a sintaxe `F-SBID` e o escape das aspas na versão FortiOS instalada antes de passar a produção.
