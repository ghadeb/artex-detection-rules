# Disclaimer

**USE AT YOUR OWN RISK.**

The rules, configurations, scripts, IOCs and documents in this repository are provided "AS IS", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose and non-infringement. In no event shall the author(s) or contributors be liable for any claim, damages or other liability, whether in an action of contract, tort or otherwise, arising from, out of or in connection with this material or the use of, or other dealings in, it.

In particular:

- **No guarantee of detection.** These detections are based on public reporting about ARTEX. They were validated only against simulated traffic, not against live ARTEX activity. They may miss attacks (false negatives) and may flag legitimate activity (false positives). Attackers can change user-agents, IPs, domains, tools and timing.
- **Operational impact.** Applying rules, rate limits, ACLs, IPS profiles or network policies can disrupt production traffic and services. Review every change, test it in a non-production environment first, keep a rollback plan and apply it only within an authorised change window.
- **Authorisation.** Run tests, scans or simulations only on systems you own or are explicitly authorised to test. You are solely responsible for complying with applicable laws, regulations, contracts and internal policies.
- **IOC freshness.** Indicators come from public sources and may be outdated or wrong. Cloud IP addresses are frequently reassigned. Revalidate them before blocking.
- **Not professional advice.** This material does not replace advice from your security vendors, incident response providers or legal counsel.
- **Trademarks.** Product and company names (Check Point, Cisco, Fortinet/FortiGate, Snort, Suricata, Falco, Grafana, Kubernetes, Microsoft, CrowdStrike and others) are trademarks of their respective owners. This repository is not affiliated with, endorsed by or sponsored by any of them.

By using any part of this repository you accept these terms.
