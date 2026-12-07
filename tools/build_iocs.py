#!/usr/bin/env python3
"""Gera os ficheiros de IoC de cada plataforma a partir de iocs/ (fonte única).

Uso (na raiz do repositório):
    python3 tools/build_iocs.py                 # usa iocs/ips.txt e iocs/domains.txt
    python3 tools/build_iocs.py --ips outro.txt --out /tmp/x   # para testes

Gera:
    checkpoint/generated/artex_ioc_feed.csv     feed CSV Check Point (só IPv4, ver p. 425 do TP Admin Guide R82)
    suricata/artex-iocs.rules                   IPs + DNS + TLS SNI
    snort/snort2/artex-iocs.rules               IPs + DNS + SNI (Snort 2.9)
    snort/snort3/artex-iocs.rules               IPs + DNS + SNI (Snort 3)
    cisco/ftd/artex-iocs.rules                  Snort 3 para FMC (SID >= 1000000)
    cisco/asa/artex-iocs.cfg                    object-groups e objetos FQDN
    fortigate/feeds/artex_ips.txt               feed para external-resource (address)
    fortigate/feeds/artex_domains.txt           feed para external-resource (domain)
"""
from __future__ import annotations

import argparse
import ipaddress
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHUNK = 100  # IPs por regra Snort/Suricata


def read_list(path: Path) -> list[str]:
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def load_ips(path: Path) -> list[ipaddress._BaseAddress]:
    seen: dict[str, ipaddress._BaseAddress] = {}
    for value in read_list(path):
        try:
            addr = ipaddress.ip_address(value.split()[0])
        except ValueError:
            print(f"aviso: ignorado (não é IP): {value!r}", file=sys.stderr)
            continue
        seen.setdefault(str(addr), addr)
    return list(seen.values())


def load_domains(path: Path) -> list[str]:
    doms = []
    for d in read_list(path):
        d = d.lower().strip(".")
        if d and d not in doms:
            doms.append(d)
    return doms


def dns_wire(domain: str) -> str:
    """'webhook.site' -> '|07|webhook|04|site|00|' (conteúdo Snort/Suricata)."""
    parts = []
    for label in domain.split("."):
        parts.append(f"|{len(label):02x}|{label}")
    return "".join(parts) + "|00|"


def chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def header(comment: str) -> str:
    return f"{comment} Gerado por tools/build_iocs.py em {date.today().isoformat()}. Não editar à mão.\n"


def suricata_rules(ips, domains) -> str:
    out = [header("#")]
    sid = 9101000
    for block in chunks([str(i) for i in ips], CHUNK):
        lst = ",".join(block)
        out.append(f'alert ip [{lst}] any -> $HOME_NET any (msg:"ARTEX IOC - trafego de IP listado pelo FBI"; classtype:trojan-activity; sid:{sid}; rev:1;)')
        out.append(f'alert ip $HOME_NET any -> [{lst}] any (msg:"ARTEX IOC - ligacao a IP listado pelo FBI"; classtype:trojan-activity; sid:{sid + 1}; rev:1;)')
        sid += 2
    sid = 9100500
    for d in domains:
        out.append(f'alert dns $HOME_NET any -> any any (msg:"ARTEX - consulta DNS a {d}"; dns.query; dotprefix; content:".{d}"; endswith; nocase; classtype:policy-violation; sid:{sid}; rev:1;)')
        out.append(f'alert tls $HOME_NET any -> any any (msg:"ARTEX - ligacao TLS a {d}"; flow:established,to_server; tls.sni; dotprefix; content:".{d}"; endswith; nocase; classtype:policy-violation; sid:{sid + 1}; rev:1;)')
        sid += 2
    return "\n".join(out) + "\n"


def snort2_rules(ips, domains) -> str:
    out = [header("#")]
    sid = 9101000
    v4 = [str(i) for i in ips if i.version == 4]
    for block in chunks(v4, CHUNK):
        lst = ",".join(block)
        out.append(f'alert ip [{lst}] any -> $HOME_NET any (msg:"ARTEX IOC - trafego de IP listado pelo FBI"; classtype:trojan-activity; sid:{sid}; rev:1;)')
        out.append(f'alert ip $HOME_NET any -> [{lst}] any (msg:"ARTEX IOC - ligacao a IP listado pelo FBI"; classtype:trojan-activity; sid:{sid + 1}; rev:1;)')
        sid += 2
    sid = 9100500
    for d in domains:
        out.append(f'alert udp $HOME_NET any -> any 53 (msg:"ARTEX - consulta DNS a {d}"; content:"{dns_wire(d)}"; nocase; classtype:policy-violation; sid:{sid}; rev:1;)')
        out.append(f'alert tcp $HOME_NET any -> $EXTERNAL_NET 443 (msg:"ARTEX - TLS ClientHello com SNI {d}"; flow:established,to_server; ssl_state:client_hello; content:"{d}"; nocase; classtype:policy-violation; sid:{sid + 1}; rev:1;)')
        sid += 2
    return "\n".join(out) + "\n"


def snort3_rules(ips, domains, base_ip_sid=9101000, base_dom_sid=9100500) -> str:
    out = [header("#")]
    sid = base_ip_sid
    for block in chunks([str(i) for i in ips], CHUNK):
        lst = ",".join(block)
        out.append(f'alert ip [{lst}] any -> $HOME_NET any ( msg:"ARTEX IOC - trafego de IP listado pelo FBI"; classtype:trojan-activity; sid:{sid}; rev:1; )')
        out.append(f'alert ip $HOME_NET any -> [{lst}] any ( msg:"ARTEX IOC - ligacao a IP listado pelo FBI"; classtype:trojan-activity; sid:{sid + 1}; rev:1; )')
        sid += 2
    sid = base_dom_sid
    for d in domains:
        out.append(f'alert udp $HOME_NET any -> any 53 ( msg:"ARTEX - consulta DNS a {d}"; content:"{dns_wire(d)}",nocase; classtype:policy-violation; sid:{sid}; rev:1; )')
        out.append(f'alert tcp $HOME_NET any -> $EXTERNAL_NET 443 ( msg:"ARTEX - TLS ClientHello com SNI {d}"; flow:established,to_server; ssl_state:client_hello; content:"{d}",nocase; classtype:policy-violation; sid:{sid + 1}; rev:1; )')
        sid += 2
    return "\n".join(out) + "\n"


def checkpoint_csv(ips) -> str:
    lines = [f"#! DESCRIPTION = ARTEX FBI IOCs ({date.today().isoformat()}),,,,,,",
             '"# UNIQ-NAME,VALUE,TYPE,CONFIDENCE,SEVERITY,PRODUCT,COMMENT",,,,,,']
    for n, ip in enumerate([i for i in ips if i.version == 4], 1):
        lines.append(f"artex_fbi_{n:04d},{ip},IP,medium,high,AB,NOTE:FBI ARTEX IOC")
    return "\n".join(lines) + "\n"


def asa_cfg(ips, domains) -> str:
    out = ["! " + header("").strip(), "object-group network ARTEX_IOC_IPS",
           " description ARTEX - IPs do aviso FBI I-120526-PSA"]
    for ip in ips:
        if ip.version == 4:
            out.append(f" network-object host {ip}")
        else:
            out.append(f" network-object host {ip}")
    if not ips:
        out.append(" ! (vazio: preencher iocs/ips.txt e voltar a gerar)")
    out.append("!")
    names = []
    for d in domains:
        name = "ARTEX_FQDN_" + d.replace(".", "_").replace("-", "_").upper()
        names.append(name)
        out += [f"object network {name}", f" fqdn v4 {d}", f" description ARTEX exfil/webhook {d}"]
    out.append("object-group network ARTEX_EXFIL_FQDN")
    out += [f" network-object object {n}" for n in names]
    out.append("!")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ips", default=str(ROOT / "iocs" / "ips.txt"))
    ap.add_argument("--domains", default=str(ROOT / "iocs" / "domains.txt"))
    ap.add_argument("--out", default=str(ROOT))
    a = ap.parse_args()
    ips = load_ips(Path(a.ips))
    doms = load_domains(Path(a.domains))
    out = Path(a.out)
    files = {
        "checkpoint/generated/artex_ioc_feed.csv": checkpoint_csv(ips),
        "suricata/artex-iocs.rules": suricata_rules(ips, doms),
        "snort/snort2/artex-iocs.rules": snort2_rules(ips, doms),
        "snort/snort3/artex-iocs.rules": snort3_rules(ips, doms),
        "cisco/ftd/artex-iocs.rules": snort3_rules(ips, doms, 1911000, 1910500),
        "cisco/asa/artex-iocs.cfg": asa_cfg(ips, doms),
        "fortigate/feeds/artex_ips.txt": "\n".join(str(i) for i in ips) + ("\n" if ips else ""),
        "fortigate/feeds/artex_domains.txt": "\n".join(doms) + "\n",
    }
    for rel, content in files.items():
        p = out / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    v6 = sum(1 for i in ips if i.version == 6)
    print(f"{len(ips)} IPs ({v6} IPv6), {len(doms)} domínios -> {len(files)} ficheiros em {out}")
    if v6:
        print("nota: IPv6 fica fora do feed Check Point e do Snort 2 (bloquear por regra de acesso)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
