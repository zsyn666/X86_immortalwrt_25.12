#!/usr/bin/env python3
"""Verify that both Turbo ACC modes accelerate real traffic on one virtual NIC."""

import argparse
from contextlib import ExitStack
import gzip
import importlib
import json
from pathlib import Path
import re
import shlex
import shutil
import socketserver
import struct
import tempfile
from threading import Lock, Thread
import time

from smoke import Guest


class EthernetBus(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), EthernetPeer)
        self.peers = set()
        self.lock = Lock()

    def __enter__(self):
        Thread(target=self.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.shutdown()
        self.server_close()


class EthernetPeer(socketserver.StreamRequestHandler):
    def handle(self):
        with self.server.lock:
            self.server.peers.add(self.request)
        try:
            while header := self.rfile.read(4):
                if len(header) != 4:
                    break
                length = struct.unpack("!I", header)[0]
                if not 14 <= length <= 65536:
                    break
                frame = self.rfile.read(length)
                if len(frame) != length:
                    break
                with self.server.lock:
                    for peer in self.server.peers - {self.request}:
                        try:
                            peer.sendall(header + frame)
                        except OSError:
                            pass
        except OSError:
            pass
        finally:
            with self.server.lock:
                self.server.peers.discard(self.request)


def configure_static(guest, address, gateway):
    guest.first_menu()
    guest.send("2")
    for prompt, answer in [("IPv4/CIDR", address + "/24"), ("网关", gateway), ("DNS", gateway)]:
        guest.expect(prompt)
        guest.send(answer)
    guest.expect("应用设置")
    guest.send("y")
    guest.set_password()
    guest.expect(f"管理地址：https://{address}/")
    guest.expect("root@", 60)


def cpu_ticks(router):
    output = router.command("head -n 1 /proc/stat")
    match = re.search(r"(?m)^cpu\s+(\d+(?:\s+\d+)+)", output)
    if not match:
        raise RuntimeError("Could not read guest CPU counters")
    ticks = list(map(int, match.group(1).split()))[:8]
    return sum(ticks), sum(ticks[3:5])


def sfe_packets(router):
    output = router.command("sfe_dump ipv4 | grep pkts_forwarded")
    match = re.search(r'pkts_forwarded="(\d+)"', output)
    if not match:
        raise RuntimeError("Could not read Shortcut-FE forwarding counters")
    return int(match.group(1))


def verify_modes(router, client):
    for name, software, shortcut in [("off", 0, 0), ("software", 1, 0), ("shortcut-fe", 0, 1)]:
        router.command(
            f"uci set turboacc.config.sw_flow={software} && uci set turboacc.config.sfe_flow={shortcut}"
            " && uci commit turboacc && /etc/init.d/turboacc restart"
        )
        before_sfe = sfe_packets(router) if shortcut else None
        before_total, before_idle = cpu_ticks(router)
        client.command("iperf3 -c 10.45.0.10 -t 8 -J > /tmp/iperf.json 2>&1 &")
        if software:
            router.command(
                r"for n in 1 2 3 4 5 6; do "
                r"grep -q 'src=10.44.0.10 dst=10.45.0.10.*\[OFFLOAD\]' /proc/net/nf_conntrack && exit 0; "
                "sleep 1; done; exit 1"
            )
        time.sleep(9)
        if shortcut and sfe_packets(router) <= before_sfe:
            raise RuntimeError("Shortcut-FE forwarding counter did not increase")
        after_total, after_idle = cpu_ticks(router)
        output = client.command("jsonfilter -i /tmp/iperf.json -e '@.end.sum_received.bits_per_second'")
        metric = re.search(r"(?m)^([0-9]+(?:[.][0-9]+)?(?:[eE][+-]?[0-9]+)?)\r?$", output)
        if not metric:
            raise RuntimeError("iperf3 did not produce a throughput result")
        busy = 100 * (1 - (after_idle - before_idle) / (after_total - before_total))
        print(f"PASS {name}: {float(metric.group(1)) / 1e6:.1f} Mbps, {busy:.1f}% guest CPU", flush=True)


def verify_nikki(router, client, server):
    profile = shlex.quote(json.dumps({"mode": "rule", "rules": ["DST-PORT,5202,REJECT", "MATCH,DIRECT"]}))
    server.command("iperf3 -s -D -p 5202 --pidfile /tmp/iperf-nikki-test.pid")
    client.command("iperf3 -c 10.45.0.10 -p 5202 -t 1 --connect-timeout 3000 >/dev/null")
    router.command(
        "mkdir -p /etc/nikki/profiles && printf '%s\\n' "
        + profile + " > /etc/nikki/profiles/verification.yaml"
    )
    router.command(
        "test $(uci get nikki.proxy.ipv4_dns_hijack) = 0"
        " && test $(uci get nikki.proxy.ipv6_dns_hijack) = 0"
        " && uci set nikki.config.profile=file:verification.yaml && uci set nikki.config.enabled=1"
        " && uci set nikki.proxy.router_proxy=0 && uci set nikki.proxy.ipv6_proxy=0"
        " && uci set nikki.proxy.udp_mode=tproxy && uci set nikki.mixin.tun_enabled=0"
        " && uci del_list 'nikki.proxy.reserved_ip=10.0.0.0/8'"
        " && uci add_list 'nikki.proxy.reserved_ip=10.44.0.1/32'"
        " && uci add_list 'nikki.proxy.reserved_ip=10.45.0.1/32' && uci commit nikki"
    )
    router.command("/etc/init.d/nikki start")
    router.command(
        "for n in $(seq 1 12); do "
        "nft list table inet nikki >/dev/null 2>&1 && pidof mihomo >/dev/null && exit 0; "
        "sleep 1; done; tail -n 12 /var/log/nikki/app.log /var/log/nikki/core.log; exit 1"
    )
    importlib.import_module("test-applications").adguard_filtering(router, "10.44.0.1")
    for name, software, shortcut in (("shortcut-fe", 0, 1), ("software", 1, 0)):
        router.command(
            f"uci set turboacc.config.sw_flow={software} && uci set turboacc.config.sfe_flow={shortcut}"
            " && uci commit turboacc && /etc/init.d/turboacc restart"
        )
        client.command("iperf3 -c 10.45.0.10 -p 5201 -t 1 --connect-timeout 3500 >/dev/null")
        client.command("! iperf3 -c 10.45.0.10 -p 5202 -t 1 --connect-timeout 3500")
        client.command("nslookup -type=A allowed.test 10.44.0.1 2>&1 | tee /dev/stderr | grep -F 192.0.2.23")
        client.command("nslookup -type=A blocked.test 10.44.0.1 2>&1 | tee /dev/stderr | grep -i NXDOMAIN")
        print(f"PASS {name}: Nikki direct/reject rules and client AdGuard Home DNS", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--kvm", action="store_true")
    parser.add_argument("--with-nikki", action="store_true")
    parser.add_argument("--nikki-only", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iwrt-flow-") as name, EthernetBus() as bus, ExitStack() as guests:
        work = Path(name)
        disk = work / "firmware.img"
        with gzip.open(args.image, "rb") as src, disk.open("wb") as dst:
            shutil.copyfileobj(src, dst)
        netdev = f"socket,id=lan,connect=127.0.0.1:{bus.server_address[1]}"
        router, client, server = (
            create_guest(guests, work, label, disk, netdev, args.kvm)
            for label in ("router", "client", "server")
        )
        configure_static(router, "10.44.0.1", "10.44.0.254")
        router.command(
            "uci delete network.lan.ipaddr && uci add_list network.lan.ipaddr=10.44.0.1/24"
            " && uci add_list network.lan.ipaddr=10.45.0.1/24 && uci commit network"
            " && ubus call network reload >/dev/null"
        )
        configure_static(client, "10.44.0.10", "10.44.0.1")
        configure_static(server, "10.45.0.10", "10.45.0.1")
        server.command("iperf3 -s -D --pidfile /tmp/iperf-server.pid")
        try:
            client.command(
                "for n in $(seq 1 6); do ping -c 1 -W 2 10.45.0.10 >/dev/null && exit 0;"
                " sleep 1; done; exit 1"
            )
        except RuntimeError:
            for label, guest in (("router", router), ("client", client), ("server", server)):
                output = guest.command("ip -4 addr show; ip -4 route; ip -4 neigh").replace("\x00", "")
                print(label, output[-1800:], flush=True)
            raise
        if not args.nikki_only:
            verify_modes(router, client)
        if args.with_nikki or args.nikki_only:
            verify_nikki(router, client, server)


def create_guest(guests, work, label, disk, netdev, use_kvm):
    directory = work / label
    directory.mkdir()
    return guests.enter_context(Guest(directory, disk, netdev, use_kvm, capture=False))


if __name__ == "__main__":
    main()
