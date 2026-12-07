# ARTEX: detection on Check Point R82 (standalone gateway or ClusterXL)

> ⚠️ **Use at your own risk.** No warranty and no guarantee of detection. Test in a non-production environment first. See [DISCLAIMER.md](../DISCLAIMER.md).

> For Maestro / Scalable Platforms, use [README-maestro.md](README-maestro.md) instead.

Nothing here has been executed. These are procedures to review and apply in an authorised window.
Order: 1 → 5. Each step starts in **Detect/Notify** mode and moves to blocking at your own risk.

## 0. Prerequisites and context

| Item | Check |
|---|---|
| Version/Take | `cpinfo -y all` on the management server and the gateway (behaviour depends on the installed Take) |
| Cluster context | **ClusterXL:** the gateway-CLI steps (2 and 3) are local to each member — run them over SSH on **every** member, active and standby. Standalone: run them on the one gateway |
| Blades | IPS enabled (step 1); Anti-Bot or Anti-Virus enabled (step 2: IOC feeds use these blades) |
| HTTPS | The port 443 signatures only work with inbound HTTPS Inspection for the published servers |
| Backup | `fw samp get > /home/admin/samp_before_$(date +%F).txt` on each member before step 3 |

## 1. IPS signatures (ARTEX user-agents)  — identical on every platform

File: `artex-checkpoint-ips.rules` (4 rules, sid 9100001–9100004).

1. SmartConsole > Security Policies > Threat Prevention > Custom Policy Tools > IPS Protections.
2. Actions > Snort Protections > Import Snort rules > choose `artex-checkpoint-ips.rules`.
3. Check that 4 protections appear with names starting **"Snort imported"**.
   If any is missing: `$FWDIR/log/SnortConvertor.elg` on the management server, look for `Failed to convert rule`.
4. In the relevant Threat Prevention profile, set the 4 protections to **Detect**.
5. Publish and install the Threat Prevention policy on the gateway or the cluster object.
   (Installing on the cluster object pushes to every member; no per-member action here.)

Validation (from an authorised test machine, against a server published over HTTP):
```sh
curl -s -o /dev/null -A "artex-auth-pentest" http://<TEST_SERVER>/
```
Logs & Monitor: `blade:IPS "ARTEX"` should show a log for the protection "Snort imported ARTEX - user-agent artex- (HTTP)".

Rollback: set the protections to Inactive in the profile and reinstall; or delete the "Snort imported ARTEX*" protections and publish/install.

Source: R82 Threat Prevention Admin Guide, pp. 165–166, 175–179.

## 2. FBI IOC feed (102 IPs)

Unlike Maestro, the feed is **not** fanned out by the Security Group: on ClusterXL you import it on
each member separately ("You must import the feed files on each Security Gateway and each Cluster Member
separately", Threat Prevention Admin Guide, p. 419).

1. Put the FBI advisory IPs (IC3, 5 Dec 2026) in `iocs/ips.txt` (repository root), one per line.
2. Generate the feed (IPv4 only, because the `IP` type of the Check Point CSV is IPv4):
   ```sh
   python3 tools/build_iocs.py      # writes checkpoint/generated/artex_ioc_feed.csv
   ```
3. Publish the CSV on an internal HTTPS server that the gateway/members can reach (preferred, so every
   member pulls the same URL). With `local_file`, the file must exist under `/home/...` on **every** member.
4. On the gateway (Expert mode), and on **each** cluster member, test first:
   ```sh
   ioc_feeds add --feed_name artex_fbi --transport https --resource "https://<INTERNAL_SERVER>/artex_ioc_feed.csv" --test true
   ```
5. If the test shows no errors, add it in Detect mode on the gateway, and on **each** cluster member:
   ```sh
   ioc_feeds add --feed_name artex_fbi --transport https --resource "https://<INTERNAL_SERVER>/artex_ioc_feed.csv" --feed_action Detect
   ```
   Then install the Threat Prevention policy.
6. Verify on the gateway, and on each member: `ioc_feeds show`.

Revalidate the list before moving to Prevent: the FBI warns that cloud IPs get reassigned.
Rollback, on the gateway and each member: `ioc_feeds delete --feed_name artex_fbi`

Source: R82 Threat Prevention Admin Guide, pp. 418–425, 429.

## 3. Rate limiting against machine-speed bursts

The SAM policy is stored locally per gateway (`$FWDIR/database/sam_policy.db`, CLI Reference, p. 309),
so on ClusterXL apply it on **each** member and verify per member — a redundant identical rule on the
standby is harmless. Start with **notify** (`-a n`), which only logs and lets traffic through. Thresholds
are starting points: measure the legitimate per-source peak for 7 days first.

```sh
# New connections per source, to the published web VIPs (notify, 24 h). Run on each member.
fw samp add -a n -l r -t 86400 -n "ARTEX-burst-notify" quota service 6/80,6/443 destination cidr:<WEB_VIP_NET>/<PREFIX> new-conn-rate 50 track source flush true

# Verify (on each member)
fw samp get
```

Once the volume is tuned, create the equivalent rule with `-a d` and delete the notify one, on each member.
Warning: in drop mode the gateway drops **all** packets matching the rule until the end of the second in which the
limit was exceeded (CLI Reference, p. 313).

Rollback (on each member):
```sh
fw samp get                       # get the rule uid
fw samp del '<RULE_UID>'
```

Source: R82 CLI Reference Guide, pp. 309–316, 324.

## 4. Restrict web server egress (Access Control)  — identical on every platform

ARTEX uses webhook and file-sharing services to receive scripts and return results.
The most robust control is an egress **allowlist** for the web server and DMZ networks:

| # | Source | Destination | Service | Action | Track |
|---|---|---|---|---|---|
| 1 | Web_DMZ_Net | Required destinations (updates, APIs, internal DNS) | specific | Accept | Log |
| 2 | Web_DMZ_Net | Any | Any | **Drop** | **Alert** |

Before the Drop, create rule 2 with Accept + Log for 7 days and list the real destinations in Logs & Monitor.
Rollback: disable rule 2 and reinstall.

## 5. Export logs to Grafana (Loki)  — identical on every platform

On the Management/Log Server (not on the gateway):
```sh
cp_log_export add name grafana-loki target-server <SYSLOG_RECEIVER_IP> target-port 1514 protocol tcp format syslog --apply-now
cp_log_export status name grafana-loki
```
The receiver is Grafana Alloy (`loki.source.syslog`, config in `../grafana/alloy-checkpoint-syslog.alloy`).
The alerts in `../grafana/loki-rules-artex.yaml` use `{job="checkpoint"}`.

Rollback: `cp_log_export delete name grafana-loki --apply-now`

Source: R82 CLI Reference Guide, pp. 84–97 (`format {generic|cef|json|leef|logrhythm|rsa|splunk|syslog}`).

## Useful Logs & Monitor queries

| Goal | Query |
|---|---|
| Signature detections | `blade:IPS "ARTEX"` |
| FBI feed | `"artex_fbi"` |
| Rate limiting | `"ARTEX-burst-notify"` |
| Any reference to the user-agents | `artex OR "norma/"` (free text; port 443 needs HTTPS Inspection) |

## Tests

The signatures use Snort 2.9 syntax and were tested with Snort 2.9.20 over simulated traffic (`tests/run_tests.py`). Snort does not reproduce the Check Point IPS engine: confirm on the gateway with the validation step above. See the repository root for the full validation-status note — these rules were not tested against live ARTEX.
