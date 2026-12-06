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
            "upstream_dns": ["127.0.0.1:11553"],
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
        " --pid-file=/tmp/dns-fixture.pid"
    )
    guest.command(
        "mkdir -p /tmp/agh-fixture && printf '%s\\n' "
        + shlex.quote(json.dumps(config, separators=(",", ":")))
        + " > /tmp/agh-fixture/AdGuardHome.yaml"
    )
    guest.command(
        "AdGuardHome -w /tmp/agh-fixture -c /tmp/agh-fixture/AdGuardHome.yaml --no-check-update"
        " >/tmp/agh-fixture/server.log 2>&1 &"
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
    print("PASS: AdGuard Home resolved the allowed domain and blocked the filtered domain", flush=True)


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
            adguard_filtering(guest)
            lucky_web(guest)


if __name__ == "__main__":
    main()
