# ARTEX: multi-platform detection rules

> ⚠️ **Use at your own risk.** Provided "as is", without warranty of any kind. Not validated against live ARTEX traffic. Test in a non-production environment and apply only with authorisation. See [DISCLAIMER.md](DISCLAIMER.md).

Rules, IOCs and procedures to detect the ARTEX attack framework. Sources: the FBI FLASH alert (13/11/2026),
FBI public service announcement I-120526-PSA (05/12/2026), Microsoft's guidance (25/11/2026), CrowdStrike (VAPOR PANDA) and NebuSec (ArtexPot).

**Everything starts in detection mode.** Move to blocking only after ~7 days without false positives.

## Infographics

| File | Content |
|---|---|
| [`docs/infographics/ARTEX-attack-chain-and-history-EN.pdf`](docs/infographics/ARTEX-attack-chain-and-history-EN.pdf) | Attack chain, lateral movement, activity 16 Nov–7 Dec 2026 and affected entities (English) |
| [`docs/infographics/ARTEX-cadeia-de-ataque-e-historico-PT.pdf`](docs/infographics/ARTEX-cadeia-de-ataque-e-historico-PT.pdf) | Same content in Portuguese |

## Structure

| Folder | System | How to apply |
|---|---|---|
| [`checkpoint/`](checkpoint/README.md) | Check Point R82 (Maestro): Snort IPS, IOC feed, rate limiting, Log Exporter | `checkpoint/README.md` |
| [`cisco/`](cisco/README.md) | Cisco ASA 9.x and Cisco Secure Firewall (FTD/FMC, Snort 3) | `cisco/README.md` |
| [`fortigate/`](fortigate/README.md) | FortiGate (FortiOS 7.x): custom IPS, threat feeds, DNS filter | `fortigate/README.md` |
| [`snort/`](snort/README.md) | Snort 2.9 and Snort 3 | `snort/README.md` |
| [`suricata/`](suricata/README.md) | Suricata 7 | `suricata/README.md` |
| [`kubernetes/`](kubernetes/README.md) | Falco, NetworkPolicy and audit (Rancher/RKE2) | `kubernetes/README.md` |
| [`grafana/`](grafana/README.md) | Loki alerts, Alloy receiver and dashboard | `grafana/README.md` |
| [`iocs/`](iocs/README.md) | Single source of IPs, domains and user-agents | `iocs/README.md` |
| `tools/build_iocs.py` | Generates every platform's IOCs from `iocs/` | `python3 tools/build_iocs.py` |
| `tests/` | Simulation with synthetic traffic | `python3 tests/run_tests.py` |

## Coverage by attack phase

| Phase | Check Point | Cisco | FortiGate | Snort/Suricata | Kubernetes | Grafana |
|---|---|---|---|---|---|---|
| Reconnaissance (user-agents, FBI IPs) | ✅ | ✅ | ✅ | ✅ | | ✅ |
| Initial access (bursts) | ✅ rate limit | ✅ threat-detection | | ✅ 4xx | | ✅ |
| Execution (web shells, shells) | | | | | ✅ Falco | ✅ |
| Credentials (secrets, DCSync) | | ✅ FTD | ✅ shadow | ✅ | ✅ Falco + audit | ✅ |
| C2 and exfiltration (webhooks, Chisel) | ✅ egress rule | ✅ | ✅ DNS filter | ✅ DNS/SNI | ✅ Falco + NetworkPolicy | ✅ |

## Simulation

`tests/run_tests.py` generates synthetic pcaps and checks what fires: 9 attack scenarios and 4 legitimate-traffic scenarios, plus logic tests.
Current result: **51/51**. Details in [`tests/RESULTS.md`](tests/RESULTS.md).

| Engine | Test type |
|---|---|
| Suricata 7.0.3 | Real engine over pcaps |
| Snort 2.9.20 (includes the Check Point signatures) | Real engine over pcaps |
| Cisco ASA, FortiGate | Pattern logic in Python (no appliance) |
| Loki + Falco | Logic: regexes and thresholds in Python |
| Snort 3, FTD, Falco (engine), LogQL (syntax) | **Not tested**: validate with `snort -T`, FMC deploy, `falco -V` and `lokitool rules lint` |

Requirements: `apt install suricata snort` and `pip install scapy pyyaml`.

## Validation status: simulated traffic only

These detections have **not** been tested against a live instance of ARTEX. They were validated only against synthetic traffic that reproduces ARTEX's publicly reported behaviours, so treat their real-world efficacy as unverified.

Live validation was deliberately avoided. ARTEX is an active intrusion framework currently used in real-world attacks against banks and government agencies, and running it carries concrete risks:

- The official repository was pulled from GitHub in October 2026, so any `git pull` today returns a fork or a copy of unknown provenance.
- Backdoored ARTEX images have been reported, along with a stealer that exfiltrated credentials from the agent's own host.
- ARTEX contains its own remote-code-execution flaw.

Installing and operating a tool like this — even inside an isolated namespace — means running live malware, so it was left out of this test cycle even though the goal is defensive.

To close the gap between simulation and real-world behaviour, validate these rules against traffic captures and indicators from genuine ARTEX incidents (e.g. provided by CrowdStrike or Darktrace), or run them in a contained lab against a safe emulator that reproduces ARTEX's observable behaviours — not against the live tool.

## Caveats

- **Use at your own risk** — see [DISCLAIMER.md](DISCLAIMER.md). No warranty, no guarantee of detection, no liability.

- User-agents and IPs are easy to change. Behavioural detections last longest.
- The domains in `iocs/domains.txt` are legitimate dual-use services: block server egress only.
- No rule from this repository has been applied in production.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Nelson Neves. See also [DISCLAIMER.md](DISCLAIMER.md).

Author: Nelson Neves (nneves@takesignal.com) | Updated 7 December 2026
