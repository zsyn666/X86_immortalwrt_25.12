#!/usr/bin/env python3
"""Exercise the BIOS image on an isolated QEMU network, without root."""

import argparse
import gzip
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener


class Guest:
    def __init__(self, directory, disk, netdev, use_kvm, capture=True):
        self.directory = directory
        self.serial = socket.socket(socket.AF_UNIX)
        self.capture = directory / "lan.pcap"
        self.log = directory / "qemu.log"
        self.output = b""
        self.password = secrets.token_urlsafe(18)
        overlay = directory / "guest.qcow2"
        subprocess.run(
            ["qemu-img", "create", "-q", "-f", "qcow2", "-F", "raw",
             "-b", str(disk), str(overlay)], check=True
        )
        console = directory / "serial"
        mac = "02:" + ":".join(secrets.token_hex(1) for _ in range(5))
        qemu = [
            "qemu-system-x86_64", "-machine", "pc", "-accel", "kvm" if use_kvm else "tcg",
            "-m", "1024", "-smp", "2", "-display", "none", "-monitor", "none",
            "-serial", f"unix:{console},server=on,wait=on",
            "-drive", f"file={overlay},format=qcow2,if=virtio",
            "-netdev", netdev, "-device", f"virtio-net-pci,netdev=lan,mac={mac}",
        ]
        if capture:
            qemu.extend(["-object", f"filter-dump,id=trace,netdev=lan,file={self.capture}"])
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(
                qemu, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            )
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    self.serial.connect(str(console))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if self.process.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(self.log.read_text(errors="replace"))
                    time.sleep(0.1)
        except BaseException:
            self.close()
            raise

    def send(self, value):
        payload = value.encode() + b"\n"
        for offset in range(0, len(payload), 16):
            self.serial.sendall(payload[offset:offset + 16])
            if offset + 16 < len(payload):
                time.sleep(0.015)

    def expect(self, value, timeout=60):
        choices = (value,) if isinstance(value, str) else value
        needles = [choice.encode() for choice in choices]
        deadline = time.monotonic() + timeout
        while True:
            hits = [(self.output.find(needle), needle) for needle in needles if needle in self.output]
            if hits:
                position, needle = min(hits)
                self.before = self.output[:position]
                self.output = self.output[position + len(needle):]
                return needle.decode()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f"Serial did not show {value!r}: {self.redacted_tail()}")
            try:
                self.serial.settimeout(remaining)
                data = self.serial.recv(65536)
            except TimeoutError as error:
                raise RuntimeError(f"Serial did not show {value!r}: {self.redacted_tail()}") from error
            if not data:
                raise RuntimeError(f"QEMU closed serial: {self.redacted_tail()}")
            self.output += data

    def redacted_tail(self):
        return self.output[-2400:].decode(errors="replace").replace("\x00", "").replace(self.password, "<redacted>")

    def command(self, command, timeout=60):
        self.send(
            f"if ( {command} ); then printf '\\nSMOKE-%s\\n' PASS; "
            "else printf '\\nSMOKE-%s\\n' FAIL; fi"
        )
        result = self.expect(("SMOKE-PASS", "SMOKE-FAIL"), timeout)
        output = self.before.decode(errors="replace").replace("\x00", "").replace(self.password, "<redacted>")
        if result == "SMOKE-FAIL":
            raise RuntimeError(f"Guest command failed: {output[-1200:]}")
        return output

    def first_menu(self):
        activate = "Please press Enter to activate this console"
        menu = "请选择 [1-3]"
        if self.expect((activate, menu), 180) == activate:
            self.send("")
            self.expect(menu)

    def set_password(self):
        self.expect("请先设置 root 密码")
        self.expect("New password:")
        self.send(self.password)
        self.expect("Retype password:")
        self.send(self.password)

    def close(self):
        self.serial.close()
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def using_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def initial_checks(guest):
    guest.first_menu()
    guest.send("3")
    guest.expect("root@", 60)
    guest.command(
        'test -n "$ZSH_VERSION" && test ! -f /etc/config/.bios-network-configured'
        ' && test ! -d /sys/firmware/efi'
        ' && test "$(uci get network.lan.auto)" = 0'
        ' && test "$(uci get network.lan.proto)" = none'
        ' && test "$(uci get dhcp.lan.ignore)" = 1'
        ' && test "$(uci get \'dhcp.@dnsmasq[0].dns_redirect\')" = 0'
        ' && test -z "$(ip -4 -o addr show scope global)"'
        ' && test "$(uci get luci.main.mediaurlbase)" = /luci-static/7dollar'
        ' && test "$(uci get nikki.proxy.ipv4_dns_hijack)" = 0'
        ' && test "$(uci get nikki.proxy.ipv6_dns_hijack)" = 0'
    )
    # DHCP uses a fixed magic cookie in its packet header.
    if bytes.fromhex("63825363") in guest.capture.read_bytes():
        raise AssertionError("The unconfigured guest sent DHCP traffic")


def luci_pages(guest, https):
    base = f"https://127.0.0.1:{https}/cgi-bin/luci/"
    # The disposable guest uses its own self-signed certificate over loopback.
    opener = build_opener(
        HTTPSHandler(context=ssl._create_unverified_context()),
        HTTPCookieProcessor(CookieJar()),
    )
    form = urlencode({"luci_username": "root", "luci_password": guest.password}).encode()
    with opener.open(base, data=form, timeout=15) as response:
        if b"/luci-static/7dollar" not in response.read():
            raise AssertionError("LuCI did not render the 7dollar theme")
    with opener.open(base + "admin/network/turboacc", timeout=15) as response:
        body = response.read()
        if b".sw_flow" not in body or b".sfe_flow" not in body:
            raise AssertionError("Turbo ACC page did not render both acceleration options")
    with opener.open(base + "admin/network/turboacc/status", timeout=15) as response:
        if json.load(response)["fastpath_state"] is not False:
            raise AssertionError("Turbo ACC is enabled by default")
    for path in ("wol", "adguardhome", "nikki/config", "lucky"):
        with opener.open(base + "admin/services/" + path, timeout=15) as response:
            if b"/luci-static/7dollar" not in response.read():
                raise AssertionError(f"LuCI page did not render: {path}")
    adguard_view = f"https://127.0.0.1:{https}/luci-static/resources/view/adguardhome/config.js"
    with opener.open(adguard_view, timeout=15) as response:
        if b"hijackOpt" not in response.read():
            raise AssertionError("LuCI does not serve the AdGuard Home DNS redirect switch")
    rpc_url = f"https://127.0.0.1:{https}/ubus"
    session = ubus_call(
        opener, rpc_url, "0" * 32, "session", "login",
        {"username": "root", "password": guest.password},
    )["ubus_rpc_session"]
    if not ubus_call(opener, rpc_url, session, "luci.wol", "stat", {})["etherwake"]:
        raise AssertionError("The LuCI WOL service did not find etherwake")
    ubus_call(
        opener, rpc_url, session, "luci.wol", "exec",
        {"name": "/usr/bin/etherwake", "args": ["-D", "-i", "br-lan", "02:11:22:33:44:66"]},
    )


def ubus_call(opener, url, session, object_name, method, args):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "call", "params": [session, object_name, method, args]}
    request = Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    with opener.open(request, timeout=15) as response:
        reply = json.load(response)
    result = reply.get("result")
    if not result or result[0] != 0:
        status = result[0] if result else reply.get("error", {}).get("code")
        raise AssertionError(f"LuCI ubus call failed for {object_name}.{method} with status {status}")
    return result[1] if len(result) > 1 else {}


def wireguard_handshake(guest):
    guest.command(
        "umask 077 && wg genkey > /tmp/key-a && wg genkey > /tmp/key-b"
        " && wg pubkey < /tmp/key-a > /tmp/pub-a && wg pubkey < /tmp/key-b > /tmp/pub-b"
    )
    for name, port, key in [("wgtesta", 51821, "a"), ("wgtestb", 51822, "b")]:
        guest.command(
            f"ip link add {name} type wireguard && wg set {name} listen-port {port} private-key /tmp/key-{key}"
            f" && ip link set {name} up"
        )
    guest.command(
        'wg set wgtestb peer "$(cat /tmp/pub-a)" allowed-ips 10.99.0.1/32'
        ' && wg set wgtesta peer "$(cat /tmp/pub-b)" allowed-ips 10.99.0.2/32'
        " endpoint 127.0.0.1:51822 persistent-keepalive 1"
    )
    guest.command(
        "for n in 1 2 3 4 5 6 7 8; do"
        " wg show wgtesta latest-handshakes | awk '$2 > 0 {ok=1} END {exit !ok}' && exit 0;"
        " sleep 1; done; exit 1"
    )
    guest.command("ip link del wgtesta && ip link del wgtestb && rm /tmp/key-a /tmp/key-b /tmp/pub-a /tmp/pub-b")


def dhcp_test(directory, disk, use_kvm):
    https, ssh = using_port(), using_port()
    while https == ssh:
        ssh = using_port()
    netdev = f"user,id=lan,restrict=on,hostfwd=tcp:127.0.0.1:{https}-:443,hostfwd=tcp:127.0.0.1:{ssh}-:22"
    with Guest(directory, disk, netdev, use_kvm) as guest:
        initial_checks(guest)
        guest.send("network-setup")
        guest.expect("请选择 [1-3]")
        guest.send("1")
        guest.expect("应用设置")
        guest.send("y")
        guest.set_password()
        guest.expect("管理地址：https://10.0.2.15/")
        guest.command("test -f /etc/config/.bios-network-configured && command -v etherwake")
        subprocess.run(
            ["curl", "--fail", "--silent", "--show-error", "--insecure", "--retry", "12", "--retry-all-errors",
             "--retry-delay", "2",
             "--max-time", "10", "--output", os.devnull, f"https://127.0.0.1:{https}/"],
            check=True,
        )
        luci_pages(guest, https)
        wireguard_handshake(guest)
        key = directory / "smoke-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        public_key = shlex.quote(key.with_suffix(".pub").read_text().strip())
        guest.command(f"printf '%s\\n' {public_key} > /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys")
        ssh_result = subprocess.check_output(
            ["ssh", "-p", str(ssh), "-i", str(key), "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={directory / 'known_hosts'}",
             "-o", "ConnectTimeout=10", "root@127.0.0.1",
             'test -n "$ZSH_VERSION" && printf "%s" "$SHELL"'],
            text=True,
        )
        if ssh_result != "/usr/bin/zsh":
            raise AssertionError(f"Unexpected SSH login shell: {ssh_result!r}")
        guest.command("etherwake -i br-lan 02:11:22:33:44:55")
        guest.send("reboot")
        guest.expect("Please press Enter to activate this console", 180)
        guest.send("")
        guest.expect("root@", 90)
        guest.command(
            'test -n "$ZSH_VERSION" && test "$(uci get network.lan.proto)" = dhcp'
            ' && test -f /etc/config/.bios-network-configured'
        )
    capture = (directory / "lan.pcap").read_bytes()
    for label, mac in (("CLI", "021122334455"), ("LuCI", "021122334466")):
        if b"\xff" * 6 + bytes.fromhex(mac) * 16 not in capture:
            raise AssertionError(f"No {label} etherwake magic packet was captured")


def static_and_rollback_test(directory, disk, use_kvm):
    with Guest(directory, disk, "hubport,id=lan,hubid=0", use_kvm) as guest:
        initial_checks(guest)
        guest.send("network-setup")
        guest.expect("请选择 [1-3]")
        guest.send("2")
        for prompt, answer in [("IPv4/CIDR", "10.44.0.8/24"), ("网关", "10.55.0.1"), ("DNS", "10.44.0.1")]:
            guest.expect(prompt)
            guest.send(answer)
        guest.expect("请输入有效")
        guest.expect("请选择 [1-3]")
        guest.send("2")
        for prompt, answer in [("IPv4/CIDR", "10.44.0.8/24"), ("网关", "10.44.0.1"), ("DNS", "10.44.0.1")]:
            guest.expect(prompt)
            guest.send(answer)
        guest.expect("应用设置")
        guest.send("y")
        guest.set_password()
        guest.expect("管理地址：https://10.44.0.8/")
        guest.send("network-setup")
        guest.expect("请选择 [1-3]")
        guest.send("1")
        guest.expect("应用设置")
        guest.send("y")
        guest.expect("等待 IPv4 地址超时", 55)
        guest.expect("已恢复修改前的网络配置")
        guest.command(
            'test "$(uci get network.lan.proto)" = static'
            ' && test "$(uci get network.lan.ipaddr)" = 10.44.0.8/24'
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--kvm", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iwrt-bios-") as name:
        work = Path(name)
        disk = work / "firmware.img"
        with gzip.open(args.image, "rb") as src, disk.open("wb") as dst:
            shutil.copyfileobj(src, dst)
        for label, test in (("dhcp", dhcp_test), ("static", static_and_rollback_test)):
            directory = work / label
            directory.mkdir()
            test(directory, disk, args.kvm)
            print(f"PASS: {label}", flush=True)


if __name__ == "__main__":
    main()
