# Simulation results

## Validation status: simulated traffic only

These detections have **not** been tested against a live instance of ARTEX. They were validated only against synthetic traffic that reproduces ARTEX's publicly reported behaviours, so treat their real-world efficacy as unverified.

Live validation was deliberately avoided. ARTEX is an active intrusion framework currently used in real-world attacks against banks and government agencies, and running it carries concrete risks:

- The official repository was pulled from GitHub in October 2026, so any `git pull` today returns a fork or a copy of unknown provenance.
- Backdoored ARTEX images have been reported, along with a stealer that exfiltrated credentials from the agent's own host.
- ARTEX contains its own remote-code-execution flaw.

Installing and operating a tool like this — even inside an isolated namespace — means running live malware, so it was left out of this test cycle even though the goal is defensive.

To close the gap between simulation and real-world behaviour, validate these rules against traffic captures and indicators from genuine ARTEX incidents (e.g. provided by CrowdStrike or Darktrace), or run them in a contained lab against a safe emulator that reproduces ARTEX's observable behaviours — not against the live tool.

| Engine | Scenario | Result | Detail |
|---|---|---|---|
| suricata | load rules (-T) | ✅ | all rules loaded |
| suricata | 01_ua_artex | ✅ | expected [9100101], got [9100101] |
| suricata | 02_ua_norma | ✅ | expected [9100102], got [9100102] |
| suricata | 03_burst_4xx | ✅ | expected [9100103], got [9100103] |
| suricata | 04_shadow_resp | ✅ | expected [9100104], got [9100104] |
| suricata | 05_privkey_resp | ✅ | expected [9100105], got [9100105] |
| suricata | 06_chisel | ✅ | expected [9100107], got [9100107] |
| suricata | 07_dns_webhook | ✅ | expected [9100500], got [9100500] |
| suricata | 08_tls_sni_webhook | ✅ | expected [9100501], got [9100501] |
| suricata | 09_ioc_ip | ✅ | expected [9101000, 9101001], got [9101000, 9101001] |
| suricata | 90_benign_browsing | ✅ | expected -, got - |
| suricata | 91_benign_dns | ✅ | expected -, got - |
| suricata | 92_benign_tls | ✅ | expected -, got - |
| suricata | 93_ua_lookalike | ✅ | expected -, got - |
| snort2 | load rules (-T) | ✅ | all rules loaded |
| snort2+checkpoint | 01_ua_artex | ✅ | expected [9100001, 9100201], got [9100001, 9100201] |
| snort2+checkpoint | 02_ua_norma | ✅ | expected [9100003, 9100202], got [9100003, 9100202] |
| snort2+checkpoint | 03_burst_4xx | ✅ | expected [9100203], got [9100203] |
| snort2+checkpoint | 04_shadow_resp | ✅ | expected [9100204], got [9100204] |
| snort2+checkpoint | 05_privkey_resp | ✅ | expected [9100205], got [9100205] |
| snort2+checkpoint | 06_chisel | ✅ | expected [9100207], got [9100207] |
| snort2+checkpoint | 07_dns_webhook | ✅ | expected [9100500], got [9100500] |
| snort2+checkpoint | 08_tls_sni_webhook | ✅ | expected [9100501], got [9100501] |
| snort2+checkpoint | 09_ioc_ip | ✅ | expected [9101000, 9101001], got [9101000, 9101001] |
| snort2+checkpoint | 90_benign_browsing | ✅ | expected -, got - |
| snort2+checkpoint | 91_benign_dns | ✅ | expected -, got - |
| snort2+checkpoint | 92_benign_tls | ✅ | expected -, got - |
| snort2+checkpoint | 93_ua_lookalike | ✅ | expected -, got - |
| cisco-asa (logic) | UA 'artex-auth-pentest' | ✅ | expected True, got True |
| cisco-asa (logic) | UA 'artex-enrich/1.0' | ✅ | expected True, got True |
| cisco-asa (logic) | UA 'ARTEX-Enrich/2' | ✅ | expected True, got True |
| cisco-asa (logic) | UA 'norma/0.3' | ✅ | expected True, got True |
| cisco-asa (logic) | UA 'Mozilla/5.0 (compatible; nartex-crawler/1.0)' | ✅ | expected False, got False |
| cisco-asa (logic) | UA 'Mozilla/5.0 Chrome/131' | ✅ | expected False, got False |
| cisco-asa (logic) | UA 'normal-agent/1.0' | ✅ | expected False, got False |
| fortigate (logic) | UA 'artex-auth-pentest' | ✅ | expected True, got True |
| fortigate (logic) | UA 'artex-enrich/1.0' | ✅ | expected True, got True |
| fortigate (logic) | UA 'ARTEX-Enrich/2' | ✅ | expected True, got True |
| fortigate (logic) | UA 'norma/0.3' | ✅ | expected True, got True |
| fortigate (logic) | UA 'Mozilla/5.0 (compatible; nartex-crawler/1.0)' | ✅ | expected False, got False |
| fortigate (logic) | UA 'Mozilla/5.0 Chrome/131' | ✅ | expected False, got False |
| fortigate (logic) | UA 'normal-agent/1.0' | ✅ | expected False, got False |
| loki+falco (logic) | K8S-01 burst of 12 cmds -> ArtexShellBurstPod | ✅ | 12 distinct commands extracted |
| loki+falco (logic) | K8S-01 3 repeated cmds -> no alert | ✅ | 3 distinct commands |
| loki+falco (logic) | K8S-03 3 secrets -> ArtexSecretSweepPod | ✅ | 3 files extracted |
| loki+falco (logic) | ARTEX-K8S-02 -> ArtexCriticalEventPod | ✅ | extracted {'id': 'ARTEX-K8S-02', 'pod': 'web-7d9f'} |
| loki+falco (logic) | ARTEX-K8S-05 -> ArtexCriticalEventPod | ✅ | extracted {'id': 'ARTEX-K8S-05', 'pod': 'web-7d9f'} |
| loki+falco (logic) | ARTEX-K8S-06 -> ArtexCriticalEventPod | ✅ | extracted {'id': 'ARTEX-K8S-06', 'pod': 'web-7d9f'} |
| loki+falco (logic) | ARTEX-K8S-07 -> ArtexCriticalEventPod | ✅ | extracted {'id': 'ARTEX-K8S-07', 'pod': 'web-7d9f'} |
| loki (logic) | ArtexWebBurst: 120 paths with 404 in one minute | ✅ | 120 paths, 120 4xx, alert=True |
| loki (logic) | ArtexWebBurst: 60 pages with 200 (browsing) | ✅ | 60 paths, 0 4xx, alert=False |

**51/51 checks passed.**
