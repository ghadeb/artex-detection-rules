# ARTEX: Cisco

> ⚠️ **Use at your own risk.** No warranty and no guarantee of detection. Test in a non-production environment first. See [DISCLAIMER.md](../DISCLAIMER.md).

| Folder | Platform | Files |
|---|---|---|
| `asa/` | Cisco ASA 9.x | `artex-asa.cfg` (HTTP inspection, ACLs, threat-detection) and `artex-iocs.cfg` (generated: object-groups) |
| `ftd/` | Cisco Secure Firewall (FTD) with FMC, Snort 3 | `artex-ftd-local.rules` and `artex-iocs.rules` (generated). SID ≥ 1000000, as FMC requires |

## ASA

1. `python3 tools/build_iocs.py` (after filling in `iocs/ips.txt`).
2. Backup: `show running-config | redirect disk0:/pre-artex.cfg`.
3. In `configure terminal`, paste `asa/artex-iocs.cfg` first and then `asa/artex-asa.cfg`, with the `<...>` values replaced.
4. Validate:
   ```
   show service-policy inspect http
   show access-list <ACL_OUTSIDE_IN> | include ARTEX
   show threat-detection scanning-threat
   ```
5. Test from an authorised machine: `curl -A "artex-auth-pentest" http://<TEST_VIP>/`, then `show logging | include ARTEX`.

Notes:
- ASA HTTP inspection only sees clear-text HTTP.
- ASA FQDN objects resolve the exact name only (`webhook.site`), not subdomains (`x.webhook.site`). That needs DNS filtering or FTD.
- If `global_policy` already uses `inspect http <map>`, add the ARTEX classes to that map instead of replacing it.
- Rollback: section at the end of `artex-asa.cfg`.

## FTD (FMC)

1. FMC > Objects > Intrusion Rules > Upload Snort 3 Rules > `ftd/artex-ftd-local.rules` (and `artex-iocs.rules` if it has IPs).
2. Policies > Intrusion > (Snort 3 policy in use) > Group Overrides > *Local Rules* > enable with the **Alert** action.
3. Deploy to the devices. Validate in Analysis > Intrusions > Events, filtering on the `ARTEX` message.
4. For the IPs you can also use Security Intelligence (Objects > Security Intelligence > Network Lists and Feeds) with `fortigate/feeds/artex_ips.txt`, a plain list served over internal HTTPS.

Move to **Drop** only after tuning. Rollback: disable the local rules and deploy.

## Tests

- **ASA:** the regexes were tested logically (Python) against malicious and legitimate user-agents. No real ASA.
- **FTD:** the rules are those in `snort/snort3` with renumbered SIDs. Not tested on Snort 3 or FMC.
