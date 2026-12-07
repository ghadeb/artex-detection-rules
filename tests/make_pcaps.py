#!/usr/bin/env python3
"""Generates synthetic pcaps simulating ARTEX behaviour plus legitimate control traffic.

Usage:  python3 tests/make_pcaps.py tests/pcaps
Each scenario is a separate pcap; tests/run_tests.py states which rules must (or must not) fire.
Addresses: 10.0.0.0/8 = internal network ($HOME_NET); 203.0.113.0/24 and 198.51.100.0/24 = Internet (RFC 5737).
"""
import random
import sys
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw, wrpcap  # noqa: E402
from scapy.layers.tls.extensions import ServerName, TLS_Ext_ServerName
from scapy.layers.tls.handshake import TLSClientHello
from scapy.layers.tls.record import TLS

T0 = 1_796_000_000.0


class Clock:
    def __init__(self):
        self.t = T0

    def tick(self, dt=0.001):
        self.t += dt
        return self.t


def tcp_session(clock, cli, srv, sport, dport, exchanges):
    """Full TCP session: handshake, (request, response) pairs and FIN."""
    pkts = []
    seq_c, seq_s = random.randint(1, 2**31), random.randint(1, 2**31)

    def add(p):
        p.time = clock.tick()
        pkts.append(p)

    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="S", seq=seq_c))
    add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="SA", seq=seq_s, ack=seq_c + 1))
    seq_c += 1
    seq_s += 1
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=seq_c, ack=seq_s))
    for req, resp in exchanges:
        add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="PA", seq=seq_c, ack=seq_s) / Raw(req))
        seq_c += len(req)
        add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="A", seq=seq_s, ack=seq_c))
        if resp:
            add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="PA", seq=seq_s, ack=seq_c) / Raw(resp))
            seq_s += len(resp)
            add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=seq_c, ack=seq_s))
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="FA", seq=seq_c, ack=seq_s))
    add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="FA", seq=seq_s, ack=seq_c + 1))
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=seq_c + 1, ack=seq_s + 1))
    return pkts


def http_req(path, ua, host="portal.example.com", extra=""):
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n{extra}\r\n").encode()


def http_resp(status, body=b"ok", reason=None):
    reason = reason or {200: "OK", 404: "Not Found", 403: "Forbidden", 101: "Switching Protocols"}.get(status, "X")
    return (f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body


def dns_query(clock, cli, name):
    p = IP(src=cli, dst="10.0.0.53") / UDP(sport=random.randint(20000, 60000), dport=53) / DNS(rd=1, qd=DNSQR(qname=name))
    p.time = clock.tick()
    return [p]


def tls_hello(clock, cli, srv, sni):
    hello = TLS(msg=[TLSClientHello(ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=sni.encode())])])])
    return tcp_session(clock, cli, srv, random.randint(20000, 60000), 443, [(bytes(hello), None)])


def scenarios():
    c = Clock()
    srv = "10.0.0.20"
    s = {}
    s["01_ua_artex"] = tcp_session(c, "203.0.113.10", srv, 40001, 80,
                                   [(http_req("/", "artex-auth-pentest"), http_resp(200))])
    s["02_ua_norma"] = tcp_session(c, "203.0.113.11", srv, 40002, 80,
                                   [(http_req("/api/docs", "norma/0.3"), http_resp(200))])
    burst = [(http_req(f"/probe/{i:03d}.php", "Mozilla/5.0 (X11; Linux x86_64)"), http_resp(404)) for i in range(120)]
    s["03_burst_4xx"] = tcp_session(c, "198.51.100.7", srv, 40003, 80, burst)
    shadow = b"root:$6$Qx91abcd$Zk3...hash...:19700:0:99999:7:::\ndaemon:*:19700:0:99999:7:::\n"
    s["04_shadow_resp"] = tcp_session(c, "203.0.113.12", srv, 40004, 80,
                                      [(http_req("/uploads/s1.php?c=cat%20/etc/shadow", "Mozilla/5.0"), http_resp(200, shadow))])
    key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
    s["05_privkey_resp"] = tcp_session(c, "203.0.113.13", srv, 40005, 80,
                                       [(http_req("/uploads/s2.php?c=cat%20~/.ssh/id_ed25519", "Mozilla/5.0"), http_resp(200, key))])
    ws = http_req("/", "Go-http-client/1.1", host="203.0.113.50",
                  extra="Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chisel-v3\r\n")
    s["06_chisel"] = tcp_session(c, "10.0.0.20", "203.0.113.50", 40006, 80, [(ws, http_resp(101, b""))])
    s["07_dns_webhook"] = dns_query(c, "10.0.0.20", "a1b2c3.webhook.site")
    s["08_tls_sni_webhook"] = tls_hello(c, "10.0.0.20", "203.0.113.60", "webhook.site")
    s["09_ioc_ip"] = tcp_session(c, "192.0.2.66", srv, 40009, 80, [(http_req("/", "curl/8.5"), http_resp(200))])
    # --- control: nothing must fire
    benign = [(http_req(f"/page/{i}", "Mozilla/5.0 (Windows NT 10.0) Chrome/131"), http_resp(200)) for i in range(60)]
    benign += [(http_req("/favicon.ico", "Mozilla/5.0 (Windows NT 10.0) Chrome/131"), http_resp(404)) for _ in range(5)]
    s["90_benign_browsing"] = tcp_session(c, "203.0.113.200", srv, 40090, 80, benign)
    s["91_benign_dns"] = dns_query(c, "10.0.0.21", "www.example.com") + dns_query(c, "10.0.0.21", "notwebhook.site")
    s["92_benign_tls"] = tls_hello(c, "10.0.0.21", "203.0.113.61", "www.example.com")
    s["93_ua_lookalike"] = tcp_session(c, "203.0.113.201", srv, 40093, 80,
                                       [(http_req("/", "Mozilla/5.0 (compatible; nartex-crawler/1.0)"), http_resp(200))])
    return s


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "tests/pcaps")
    out.mkdir(parents=True, exist_ok=True)
    random.seed(7)
    for name, pkts in scenarios().items():
        wrpcap(str(out / f"{name}.pcap"), pkts)
    print(f"pcaps written to {out}")


if __name__ == "__main__":
    main()
