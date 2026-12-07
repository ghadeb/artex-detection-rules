# ARTEX: FortiGate (FortiOS 7.x)

> ⚠️ **Use at your own risk.** No warranty and no guarantee of detection. Test in a non-production environment first. See [DISCLAIMER.md](../DISCLAIMER.md).

| File | Content |
|---|---|
| `artex-fortios.conf` | Custom IPS signatures, IPS sensor, external resources, FBI IP policy and DNS filter profile |
| `feeds/artex_ips.txt` | Generated: plain IP list for the `address` external resource |
| `feeds/artex_domains.txt` | Generated: webhook/OAST domains for the `domain` external resource |

## Apply

1. `python3 tools/build_iocs.py` and publish `feeds/*.txt` on an internal HTTPS server the FortiGate can reach.
2. Backup: `execute backup config ftp|tftp|usb ...` or System > Configuration > Backup.
3. Paste `artex-fortios.conf` into the CLI one block at a time, with the `<...>` values replaced:
   - signature IDs are shown by `show ips custom`;
   - the DNS filter external category is shown in Security Fabric > External Connectors.
4. Apply the `ARTEX-sensor` sensor to the web VIP policy and the `ARTEX-DMZ-dns` profile to the DMZ egress policy.
5. The `ARTEX-FBI-IOC-IN` policy is created **disabled**: move it to the top, review it and only then enable it.

## Validate

```
diagnose ips signature list | grep ARTEX
diagnose sys external-resource stats
execute log filter category 4      (UTM/IPS)  ->  execute log display
```
Authorised test: `curl -A "artex-auth-pentest" http://<TEST_VIP>/` should produce an IPS log `ARTEX.UserAgent.artex`.
For HTTPS, the sensor only sees headers with SSL deep inspection (inbound).

## Phase 2 (blocking)

In the sensor, `set action block`. In the DNS filter, `set action block`. On the FBI IP policy, `set status enable`.

## Rollback

```
config firewall policy ; delete <id ARTEX-FBI-IOC-IN> ; end
config ips sensor ; delete "ARTEX-sensor" ; end          (after removing it from the policies)
config dnsfilter profile ; delete "ARTEX-DMZ-dns" ; end
config system external-resource ; delete "ARTEX_FBI_IPS" ; delete "ARTEX_EXFIL_DOMAINS" ; end
config ips custom ; delete "ARTEX.UserAgent.artex" ; delete "ARTEX.UserAgent.norma" ; delete "ARTEX.Chisel.WebSocket" ; delete "ARTEX.Shadow.Response" ; end
```

## Tests

The signature patterns were tested logically (Python) against malicious and legitimate user-agents. No real FortiGate.
Confirm the `F-SBID` syntax and quote escaping on the installed FortiOS version before production.
