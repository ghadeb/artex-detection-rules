#!/usr/bin/env python3
"""Simulation: runs the network rules over the synthetic pcaps and checks what fires.

Requirements: suricata (7.x), snort (2.9.x), scapy, pyyaml.  Usage, from the repository root:
    python3 tests/run_tests.py
Real engines: Suricata (suricata/), Snort 2.9 (snort/snort2/ and checkpoint/, same syntax).
Logic simulation in Python (without the vendor engine): Cisco ASA and FortiGate patterns,
Loki rules (thresholds) and the link between Falco output and the Loki regexes.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(tempfile.mkdtemp(prefix="artex-tests-"))
PCAPS = WORK / "pcaps"
GEN = WORK / "gen"
results: list[tuple[str, str, bool, str]] = []  # (engine, scenario, ok, detail)

EXPECT_SURICATA = {
    "01_ua_artex": {9100101}, "02_ua_norma": {9100102}, "03_burst_4xx": {9100103},
    "04_shadow_resp": {9100104}, "05_privkey_resp": {9100105}, "06_chisel": {9100107},
    "07_dns_webhook": {9100500}, "08_tls_sni_webhook": {9100501}, "09_ioc_ip": {9101000, 9101001},
    "90_benign_browsing": set(), "91_benign_dns": set(), "92_benign_tls": set(), "93_ua_lookalike": set(),
}
EXPECT_SNORT2 = {
    "01_ua_artex": {9100201, 9100001}, "02_ua_norma": {9100202, 9100003}, "03_burst_4xx": {9100203},
    "04_shadow_resp": {9100204}, "05_privkey_resp": {9100205}, "06_chisel": {9100207},
    "07_dns_webhook": {9100500}, "08_tls_sni_webhook": {9100501}, "09_ioc_ip": {9101000, 9101001},
    "90_benign_browsing": set(), "91_benign_dns": set(), "92_benign_tls": set(), "93_ua_lookalike": set(),
}

SNORT_CONF = """
ipvar HOME_NET 10.0.0.0/8
ipvar EXTERNAL_NET !$HOME_NET
ipvar HTTP_SERVERS $HOME_NET
portvar HTTP_PORTS [80,8080]
config checksum_mode: none
include /etc/snort/classification.config
include /etc/snort/reference.config
config disable_decode_alerts
dynamicpreprocessor directory /usr/lib/snort/snort_dynamicpreprocessor/
dynamicengine /usr/lib/snort/snort_dynamicengine/libsf_engine.so
preprocessor frag3_global
preprocessor frag3_engine
preprocessor stream5_global: track_tcp yes, track_udp yes
preprocessor stream5_tcp: policy first, ports both all
preprocessor stream5_udp
preprocessor http_inspect: global iis_unicode_map /etc/snort/unicode.map 1252
preprocessor http_inspect_server: server default profile all ports { 80 8080 } extended_response_inspection inspect_gzip normalize_utf
preprocessor ssl: ports { 443 }
include {rules}
"""


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def record(engine, scen, expected, got):
    ok = expected == got
    detail = f"expected {sorted(expected) or '-'}, got {sorted(got) or '-'}"
    results.append((engine, scen, ok, detail))


def setup():
    PCAPS.mkdir(parents=True)
    sh([sys.executable, str(ROOT / "tests/make_pcaps.py"), str(PCAPS)], check=True)
    ips = WORK / "test_ips.txt"
    ips.write_text("192.0.2.66\n2001:db8::66\n")
    sh([sys.executable, str(ROOT / "tools/build_iocs.py"), "--ips", str(ips), "--out", str(GEN)], check=True)


def run_suricata():
    rules = WORK / "suricata.rules"
    rules.write_text((ROOT / "suricata/artex.rules").read_text() + (GEN / "suricata/artex-iocs.rules").read_text())
    t = sh(["suricata", "-T", "-S", str(rules), "--set", "vars.address-groups.DC_SERVERS=[10.0.0.5]", "-l", str(WORK)])
    results.append(("suricata", "load rules (-T)", t.returncode == 0, (t.stderr or t.stdout).strip().splitlines()[-1] if t.returncode else "all rules loaded"))
    for pcap in sorted(PCAPS.glob("*.pcap")):
        log = WORK / f"sur_{pcap.stem}"
        log.mkdir()
        sh(["suricata", "-r", str(pcap), "-S", str(rules), "-k", "none", "-l", str(log),
            "--set", "vars.address-groups.DC_SERVERS=[10.0.0.5]", "--runmode", "single"])
        got = set()
        eve = log / "eve.json"
        if eve.exists():
            for line in eve.read_text().splitlines():
                ev = json.loads(line)
                if ev.get("event_type") == "alert":
                    got.add(ev["alert"]["signature_id"])
        record("suricata", pcap.stem, EXPECT_SURICATA[pcap.stem], got)


def run_snort2():
    rules = WORK / "snort2.rules"
    rules.write_text((ROOT / "snort/snort2/artex.rules").read_text()
                     + (GEN / "snort/snort2/artex-iocs.rules").read_text()
                     + (ROOT / "checkpoint/artex-checkpoint-ips.rules").read_text())
    conf = WORK / "snort.conf"
    conf.write_text(SNORT_CONF.replace("{rules}", str(rules)))
    t = sh(["snort", "-T", "-q", "-c", str(conf)])
    results.append(("snort2", "load rules (-T)", t.returncode == 0, "all rules loaded" if t.returncode == 0 else t.stderr.strip().splitlines()[-1]))
    for pcap in sorted(PCAPS.glob("*.pcap")):
        r = sh(["snort", "-q", "-c", str(conf), "-r", str(pcap), "-A", "console", "-k", "none"])
        got = {int(m) for m in re.findall(r"\[1:(\d+):\d+\]", r.stdout)}
        record("snort2+checkpoint", pcap.stem, EXPECT_SNORT2[pcap.stem], got)


def run_logic():
    """Vendor patterns with no engine available: logical evaluation of the same patterns."""
    ua_cases = {"artex-auth-pentest": True, "artex-enrich/1.0": True, "ARTEX-Enrich/2": True,
                "norma/0.3": True, "Mozilla/5.0 (compatible; nartex-crawler/1.0)": False,
                "Mozilla/5.0 Chrome/131": False, "normal-agent/1.0": False}
    # Cisco ASA: the regexes from artex-asa.cfg (ASA syntax evaluated with Python re, equivalent here)
    asa = (ROOT / "cisco/asa/artex-asa.cfg").read_text()
    pats = [re.compile(p) for p in re.findall(r'^regex ARTEX_\S+ "(.+)"$', asa, re.M)]
    for ua, want in ua_cases.items():
        got = any(p.search(ua) for p in pats)
        results.append(("cisco-asa (logic)", f"UA {ua!r}", got == want, f"expected {want}, got {got}"))
    # FortiGate: --pattern with --context header --no_case = case-insensitive substring in the header block
    forti = (ROOT / "fortigate/artex-fortios.conf").read_text()
    fpats = [p.replace('\\"', "").lower() for p in re.findall(r'--pattern \\"(User-Agent: [^\\]+)\\"', forti)]
    for ua, want in ua_cases.items():
        headers = f"Host: x\r\nUser-Agent: {ua}\r\n".lower()
        got = any(p in headers for p in fpats)
        results.append(("fortigate (logic)", f"UA {ua!r}", got == want, f"expected {want}, got {got}"))


def run_loki_falco_logic():
    """Checks that Falco rule output is parsed by the Loki alert regexes and simulates the thresholds."""
    import yaml
    falco = yaml.safe_load((ROOT / "kubernetes/falco-artex-rules.yaml").read_text())
    outputs = {r["rule"].split()[0]: r["output"] for r in falco if "rule" in r}
    sample = {"%proc.pname": "php-fpm8.2", "%proc.name": "sh", "%k8s.ns.name": "shop", "%k8s.pod.name": "web-7d9f",
              "%proc.cmdline": "sh -c id", "%container.image.repository": "nginx", "%fd.name": "/etc/shadow",
              "%proc.aname[2]": "php-fpm8.2", "%fd.sip.name": "a1.webhook.site", "%fd.sip": "203.0.113.60", "%fd.sport": "443"}

    def render(tpl, **over):
        s = tpl
        vals = {**sample, **over}
        for k in sorted(vals, key=len, reverse=True):
            s = s.replace(k, vals[k])
        return s

    # K8S-01: >=10 distinct commands in 5 min per pod (regex from loki-rules-artex.yaml)
    rx01 = re.compile(r"pod=(?P<pod>\S+) cmd=(?P<cmd>.*) img=")
    lines = [render(outputs["ARTEX-K8S-01"], **{"%proc.cmdline": f"sh -c cmd{i}"}) for i in range(12)]
    cmds = {m.group("cmd") for m in map(rx01.search, lines) if m and m.group("pod") == "web-7d9f"}
    results.append(("loki+falco (logic)", "K8S-01 burst of 12 cmds -> ArtexShellBurstPod", len(cmds) >= 10, f"{len(cmds)} distinct commands extracted"))
    lines = [render(outputs["ARTEX-K8S-01"], **{"%proc.cmdline": f"sh -c cmd{i % 3}"}) for i in range(12)]
    cmds = {m.group("cmd") for m in map(rx01.search, lines) if m}
    results.append(("loki+falco (logic)", "K8S-01 3 repeated cmds -> no alert", len(cmds) < 10, f"{len(cmds)} distinct commands"))
    # K8S-03: >=3 distinct files
    rx03 = re.compile(r"pod=(?P<pod>\S+) file=(?P<f>\S+)")
    files = ["/etc/shadow", "/app/.env", "/root/.ssh/id_ed25519"]
    got = {rx03.search(render(outputs["ARTEX-K8S-03"], **{"%fd.name": f})).group("f") for f in files}
    results.append(("loki+falco (logic)", "K8S-03 3 secrets -> ArtexSecretSweepPod", len(got) >= 3, f"{len(got)} files extracted"))
    # K8S-02/05/06/07: id and pod extracted by the ArtexCriticalEventPod regex
    rxc = re.compile(r"(?P<id>ARTEX-K8S-0[2567]) .*pod=(?P<pod>\S+)")
    for rid in ("ARTEX-K8S-02", "ARTEX-K8S-05", "ARTEX-K8S-06", "ARTEX-K8S-07"):
        m = rxc.search(render(outputs[rid]))
        ok = bool(m) and m.group("id") == rid and m.group("pod") == "web-7d9f"
        results.append(("loki+falco (logic)", f"{rid} -> ArtexCriticalEventPod", ok, f"extracted {m.groupdict() if m else None}"))
    # Ingress: burst of 120 paths / 120 404s from one IP; normal browsing must not fire
    pat = re.compile(r'^(?P<ip>\S+) - \S+ \[[^\]]+\] "\S+ (?P<path>\S+) \S+" (?P<status>\d{3}) ')

    def ingress(ip, n, status, distinct=True):
        return [f'{ip} - - [07/Dec/2026:10:00:{i % 60:02d} +0000] "GET /p/{i if distinct else 1} HTTP/1.1" {status} 12 "-" "x" 300 0.001 [up] [] 10.42.0.5:80 12 0.001 200 id'
                for i in range(n)]

    for label, logs, want in (("120 paths with 404 in one minute", ingress("198.51.100.7", 120, 404), True),
                              ("60 pages with 200 (browsing)", ingress("203.0.113.200", 60, 200), False)):
        parsed = [pat.match(l).groupdict() for l in logs]
        paths = {p["path"] for p in parsed}
        e4 = sum(1 for p in parsed if p["status"].startswith("4"))
        fired = len(paths) >= 100 and e4 >= 50
        results.append(("loki (logic)", f"ArtexWebBurst: {label}", fired == want, f"{len(paths)} paths, {e4} 4xx, alert={fired}"))


def main():
    for tool in ("suricata", "snort"):
        if not shutil.which(tool):
            print(f"missing {tool}: install it before running the tests", file=sys.stderr)
            return 2
    setup()
    run_suricata()
    run_snort2()
    run_logic()
    run_loki_falco_logic()
    width = max(len(r[1]) for r in results)
    fails = 0
    lines = ["| Engine | Scenario | Result | Detail |", "|---|---|---|---|"]
    for eng, scen, ok, det in results:
        fails += not ok
        print(f"{'OK  ' if ok else 'FAIL'} {eng:22} {scen:{width}}  {det}")
        lines.append(f"| {eng} | {scen} | {'✅' if ok else '❌'} | {det} |")
    (ROOT / "tests/RESULTS.md").write_text("# Simulation results\n\n" + "\n".join(lines)
                                          + f"\n\n**{len(results) - fails}/{len(results)} checks passed.**\n", encoding="utf-8")
    print(f"\n{len(results) - fails}/{len(results)} OK — details in tests/RESULTS.md")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
