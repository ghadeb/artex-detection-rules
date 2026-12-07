# IOCs: single source of truth

> ⚠️ **Use at your own risk.** No warranty and no guarantee of detection. Test in a non-production environment first. See [DISCLAIMER.md](../DISCLAIMER.md).

| File | Content |
|---|---|
| `ips.txt` | IPs from the FBI advisory (I-120526-PSA). **Empty**: fill in from the official advisory |
| `domains.txt` | Webhook/OAST services used to receive scripts and return results (dual-use) |
| `user-agents.txt` | ARTEX default user-agents (reference; already in the rules) |

After any change, run from the repository root:
```sh
python3 tools/build_iocs.py
```
This generates the files for each platform: Check Point, Suricata, Snort 2/3, Cisco ASA/FTD and FortiGate.
Cloud IPs get reassigned: revalidate the list before moving to blocking.
