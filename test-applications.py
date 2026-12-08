#!/usr/bin/env python3
"""Check AdGuard Home DNS filtering and the Lucky web service in a BIOS guest."""

import argparse
import gzip
import importlib
import json
from pathlib import Path
import shlex
import shutil
import tempfile

from smoke import Guest


def adguard_initial_defaults(guest):
    guest.command(
        "test ! -e /etc/adguardhome/adguardhome.yaml"
        " && mkdir -p /tmp/agh-defaults"
        " && { AdGuardHome -w /tmp/agh-defaults -c /tmp/agh-defaults/AdGuardHome.yaml"
        " --web-addr 127.0.0.1:13080 --no-check-update >/tmp/agh-defaults/server.log 2>&1"
        " & echo $! >/tmp/agh-defaults/server.pid; }"
    )
    guest.command(
        "curl -fsS --retry 10 --retry-delay 1 --retry-connrefused --max-time 3 "
        "http://127.0.0.1:13080/control/install/get_addresses >/dev/null"
    )
    settings = {
        "username": "root", "password": guest.password,
        "web": {"ip": "127.0.0.1", "port": 13080},
        "dns": {"ip": "127.0.0.1", "port": 15353},
    }
    guest.command(
        "printf '%s' " + shlex.quote(json.dumps(settings))
        + " | curl -fsS -H 'Content-Type: application/json' --data-binary @- "
        "http://127.0.0.1:13080/control/install/configure"
    )
    guest.command(
        "f=/tmp/agh-defaults/AdGuardHome.yaml"
        " && test $(yq '.dns.upstream_dns[0]' $f) = 127.0.0.1:1053"
        " && test $(yq '.dns.fallback_dns[0]' $f) = https://223.5.5.5/dns-query"
        " && test $(yq '.dns.fallback_dns[1]' $f) = https://120.53.53.53/dns-query"
        " && test $(yq '.dns.upstream_mode' $f) = parallel"
        " && test $(yq '.dns.upstream_timeout' $f) = 3s"
        " && kill $(cat /tmp/agh-defaults/server.pid)"
    )
    print("PASS: Fresh AdGuard Home setup uses the compiled DNS defaults", flush=True)


def adguard_filtering(guest, lan_address=None):
    listen_addresses = ["127.0.0.1"]
    if lan_address:
        listen_addresses.append(lan_address)
    config = {
        "schema_version": 34,
        "http": {"address": "127.0.0.1:3081"},
        "dns": {
            "bind_hosts": listen_addresses,
            "port": 53,
            "upstream_dns": ["127.0.0.1:1"],
            "fallback_dns": ["127.0.0.1:11553"],
            "bootstrap_dns": ["127.0.0.1:11553"],
        },
        "filtering": {"filtering_enabled": True, "protection_enabled": True, "blocking_mode": "nxdomain"},
        "user_rules": ["||blocked.test^"],
        "filters": [],
    }
    guest.command(
        "uci set 'dhcp.@dnsmasq[0].port=0' && uci commit dhcp && /etc/init.d/dnsmasq restart"
    )
    guest.command(
        "dnsmasq --port=11553 --bind-interfaces --listen-address=127.0.0.1"
        " --no-resolv --address=/allowed.test/192.0.2.23 --address=/blocked.test/192.0.2.23"
        " --address=/www.iana.org/192.0.2.42"
        " --pid-file=/tmp/dns-fixture.pid"
    )
    guest.command(
        "mkdir -p /tmp/agh-fixture && printf '%s\\n' "
        + shlex.quote(json.dumps(config, separators=(",", ":")))
        + " > /tmp/agh-fixture/AdGuardHome.yaml"
    )
    guest.command(
        "AdGuardHome -w /tmp/agh-fixture -c /tmp/agh-fixture/AdGuardHome.yaml --no-check-update"
        " >/tmp/agh-fixture/server.log 2>&1 & echo $! >/tmp/agh-fixture/server.pid"
    )
    guest.command(
        "curl -fsS --retry 10 --retry-delay 1 --retry-connrefused --max-time 3 http://127.0.0.1:3081/ >/dev/null"
        " || { tail -n 12 /tmp/agh-fixture/server.log; exit 1; }"
    )
    guest.command("nslookup allowed.test 127.0.0.1 2>&1 | grep -F 192.0.2.23")
    guest.command("nslookup blocked.test 127.0.0.1 2>&1 | grep -i NXDOMAIN")
    if lan_address:
        guest.command(
            f"nslookup allowed.test {lan_address} 2>&1 | tee /dev/stderr | grep -F 192.0.2.23"
            " || { netstat -lntu; tail -n 15 /tmp/agh-fixture/server.log; exit 1; }"
        )
    print("PASS: AdGuard Home used its fallback DNS and blocked the filtered domain", flush=True)


def adguard_guard_and_root_login(guest):
    guest.command(
        "test $(uci get adguardhome.config.hijack) = 0"
        " && test $(uci get nikki.mixin.mixin_file_content) = 1"
        " && grep -F 'https://120.53.53.53/dns-query' /etc/nikki/mixin.yaml"
        " && ! test -e /etc/nftables.d/90-adguard-dns.nft"
        " && ! nft list table inet adguard_dns_guard 2>/dev/null"
    )
    guest.command("uci set adguardhome.config.hijack=1 && uci commit adguardhome")
    guest.command(
        "for i in $(seq 1 16); do nft list table inet adguard_dns_guard >/dev/null 2>&1 "
        "&& exit 0; sleep 1; done; exit 1"
    )
    guest.command("kill $(cat /tmp/agh-fixture/server.pid)")
    guest.command(
        "for i in $(seq 1 16); do ! nft list table inet adguard_dns_guard >/dev/null 2>&1 "
        "&& exit 0; sleep 1; done; exit 1"
    )
    print("PASS: DNS redirection is opt-in and removed when AdGuard Home stops", flush=True)

    guest.command(
        "mkdir -p /etc/adguardhome && cp /tmp/agh-fixture/AdGuardHome.yaml /etc/adguardhome/adguardhome.yaml"
        " && uci set adguardhome.config.enabled=1 && uci set adguardhome.config.hijack=0"
        " && uci set adguardhome.config.work_dir=/var/lib/adguardhome && uci commit adguardhome"
        " && /etc/init.d/adguardhome start"
        " && curl -fsS --retry 10 --retry-delay 1 --retry-connrefused --max-time 3"
        " http://127.0.0.1:3081/ >/dev/null"
    )
    guest.send("adguard-root-sync")
    guest.expect("Current OpenWrt root password: ")
    guest.send(guest.password)
    guest.expect("AdGuard Home root password synchronized.", timeout=60)
    curl = (
        "curl -sS --retry 10 --retry-delay 1 --retry-connrefused --max-time 3"
        " --cacert /etc/adguardhome/openwrt-management.crt"
        " --resolve 10.44.0.1:3443:127.0.0.1"
    )
    guest.command(
        f"code=$({curl} -o /dev/null -w '%{{http_code}}' https://10.44.0.1:3443/control/profile)"
        ' && { [ "$code" = 401 ] || [ "$code" = 403 ]; }'
    )
    credentials = shlex.quote(json.dumps({"name": "root", "password": guest.password}))
    guest.command(
        f"printf '%s' {credentials} | {curl} -f -c /tmp/agh-session"
        " -H 'Content-Type: application/json' --data-binary @- https://10.44.0.1:3443/control/login"
        f" && {curl} -f -b /tmp/agh-session https://10.44.0.1:3443/control/profile | grep -q root"
    )
    print("PASS: OpenWrt root credentials authenticate to AdGuard Home over HTTPS", flush=True)


def lucky_web(guest):
    guest.command(
        "uci set 'lucky.@lucky[0].enabled=1' && uci commit lucky && /etc/init.d/lucky start"
    )
    guest.command(
        "curl -fsS --retry 25 --retry-delay 2 --retry-connrefused --max-time 3 http://127.0.0.1:16601/ >/dev/null"
        " || { logread -e lucky | tail -12; exit 1; }", timeout=110
    )
    print("PASS: Lucky served its local web console", flush=True)


def main():
    configure_static = importlib.import_module("test-forwarding").configure_static
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--kvm", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iwrt-services-") as directory:
        work = Path(directory)
        disk = work / "firmware.img"
        with gzip.open(args.image, "rb") as src, disk.open("wb") as dst:
            shutil.copyfileobj(src, dst)
        with Guest(work, disk, "user,id=lan,restrict=on", args.kvm, capture=False) as guest:
            configure_static(guest, "10.44.0.1", "10.44.0.254")
            adguard_initial_defaults(guest)
            adguard_filtering(guest, "10.44.0.1")
            adguard_guard_and_root_login(guest)
            lucky_web(guest)


if __name__ == "__main__":
    main()
