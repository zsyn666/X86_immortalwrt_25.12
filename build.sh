#!/usr/bin/env bash
set -euo pipefail

# The OpenWrt Go recipe interpolates PATH into a shell command. Windows PATH
# entries imported by WSL can contain spaces and parentheses.
if [[ -n ${WSL_DISTRO_NAME:-} ]]; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

project=$(cd -- "$(dirname -- "$0")" && pwd)
work=${BUILD_WORKDIR:-/var/tmp/immortalwrt-25.12.2-bios}
jobs=${BUILD_JOBS:-8}
export DOWNLOAD_MIRROR="${DOWNLOAD_MIRROR:-https://sources.openwrt.org;https://sources.immortalwrt.org}"
export CURL_OPTIONS="${CURL_OPTIONS:---speed-limit 2048 --speed-time 20}"
if (( EUID == 0 )); then
    echo "Run this build as an unprivileged Linux user." >&2
    exit 1
fi
mkdir -p "$work"
cd "$work"
work=$PWD
exec 9>"$work/build.lock"
flock -n 9

fetch_source() {
    local name=$1 repo=$2 ref=$3
    if [[ -f "$name/.download-complete" ]] && [[ $(<"$name/.download-complete") == "$ref" ]]; then
        return
    fi
    if [[ -d "$name/.git" ]] && [[ $(git -C "$name" rev-parse HEAD) == "$ref" ]]; then
        return
    fi
    local tmp
    tmp=$(mktemp -d "$work/.download.XXXXXX")
    curl -fLsS --retry 4 --connect-timeout 15 --max-time 420 \
        "https://codeload.github.com/$repo/tar.gz/$ref" -o "$tmp/source.tar.gz"
    mkdir "$tmp/tree"
    tar -xzf "$tmp/source.tar.gz" --strip-components=1 -C "$tmp/tree"
    printf '%s\n' "$ref" > "$tmp/tree/.download-complete"
    if [[ -e "$name" ]]; then
        mv "$name" "$tmp/previous"
    fi
    mv "$tmp/tree" "$name"
    rm -f "$tmp/source.tar.gz"
    if [[ ! -e "$tmp/previous" ]]; then
        rmdir "$tmp"
    fi
}

compile_firmware() {
    cd "$work/source"
    make -j"$jobs" V=s

    artifact_dir="$work/candidate"
    mkdir -p "$artifact_dir"
    image=immortalwrt-25.12.2-x86-64-generic-ext4-combined.img.gz
    target=bin/targets/x86/64
    install -m 644 "$target/immortalwrt-x86-64-generic-ext4-combined.img.gz" "$artifact_dir/$image"
    install -m 644 "$target/immortalwrt-x86-64-generic.manifest" "$artifact_dir/packages.manifest"
    install -m 644 bin/packages/x86_64/base/console-zh-1-r1.apk "$artifact_dir/"
    (
        cd "$artifact_dir"
        gzip -t "$image"
        sha256sum "$image" > SHA256SUMS
        sha256sum console-zh-1-r1.apk > console-zh-1-r1.apk.sha256
    )
}

# CI runs the download separately so it can time out and retry independently.
if [[ ${1:-} == compile ]]; then
    compile_firmware
    exit 0
fi

pids=()
while read -r name repo ref; do
    fetch_source "$name" "$repo" "$ref" &
    pids+=("$!")
done < "$project/sources.lock"
failed=0
for pid in "${pids[@]}"; do
    wait "$pid" || failed=1
done
(( failed == 0 ))

cd "$work/source"
grep -Fx 'r38135-0c4cd0f9920a' version
mkdir -p package/custom
mkdir -p package/custom/console-zh
rsync -a "$project/console-zh/" package/custom/console-zh/
for name in packages luci routing telephony; do
    printf 'src-link %s %s/%s\n' "$name" "$work" "$name"
done > feeds.conf

# The WOL RPC is strict ucode and its exec handler needs a local argument list.
wol_rpc="$work/luci/applications/luci-app-wol/root/usr/share/rpcd/ucode/luci.wol"
sed -i 's/^\([[:space:]]*\)parts = map(/\1const parts = map(/' "$wol_rpc"
grep -Fq 'const parts = map(request.args.args, shellquote);' "$wol_rpc"

agh_recipe="$work/packages/net/adguardhome"
mkdir -p "$agh_recipe/patches"
cp "$project/patches/adguardhome-dns-defaults.patch" "$agh_recipe/patches/900-firmware-dns-defaults.patch"
agh_luci="$work/luci/applications/luci-app-adguardhome"
if ! grep -Fq 'const hijackOpt = ' "$agh_luci/htdocs/luci-static/resources/view/adguardhome/config.js"; then
    patch -d "$agh_luci" -p1 < "$project/patches/luci-adguardhome-dns-guard.patch"
fi

mkdir -p package/custom/adguard-integration
rsync -a "$project/adguard-integration/" package/custom/adguard-integration/
cp -aT "$work/turbo-luci-locked/luci-app-turboacc" package/custom/luci-app-turboacc
cp -aT "$work/turbo-package-locked/shortcut-fe" package/custom/shortcut-fe
cp -aT "$work/nikki/nikki" package/custom/nikki
patch -d package/custom/nikki -p1 < "$project/patches/nikki-dns-fallback.patch"
cp -aT "$work/nikki/mihomo-meta" package/custom/mihomo-meta
patch -d package/custom/mihomo-meta -p1 < "$project/mihomo-source.patch"
cp -aT "$work/nikki/luci-app-nikki" package/custom/luci-app-nikki
cp -aT "$work/lucky-locked/lucky" package/custom/lucky
cp -aT "$work/lucky-locked/luci-app-lucky" package/custom/luci-app-lucky
# The x86-64 release lists this SHA-256 for Lucky 3.5.0.
grep -Fxq 'PKG_VERSION:=3.5.0' package/custom/lucky/Makefile
sed -i 's/^PKG_HASH:=skip$/PKG_HASH:=51de79d5ccac4f22fc0b3b311f7f6641b92d6469066dc135e73bb717f843b816/' \
    package/custom/lucky/Makefile
mkdir -p package/custom/luci-theme-7dollar
rsync -a --exclude=.git "$work/7dollar/" package/custom/luci-theme-7dollar/

# Kconfig upstream treats the modules as build-time alternatives. The LuCI
# settings and init script still make the two modes mutually exclusive at runtime.
sed -i '/^config PACKAGE_.*_INCLUDE_SHORTCUT_FE$/,/^$/ { /depends on PACKAGE_.*_INCLUDE_OFFLOADING=n/d; }' \
    package/custom/luci-app-turboacc/Makefile
sed -i -E "s/(option (sw_flow|hw_flow|sfe_flow|fullcone_nat|bbr_cca)) '1'/\1 '0'/" \
    package/custom/luci-app-turboacc/root/etc/config/turboacc

for patch in "$work/turbo-package-locked/hack-6.12/"*.patch \
    "$work/turbo-package-locked/pending-6.12/613-netfilter_optional_tcp_window_check.patch"; do
    destination="target/linux/generic/${patch#"$work/turbo-package-locked/"}"
    if [[ -e "$destination" ]] && ! cmp -s "$patch" "$destination"; then
        echo "Kernel patch conflicts with existing file: $destination" >&2
        exit 1
    fi
    cp "$patch" "$destination"
done
grep -q CONFIG_SHORTCUT_FE target/linux/generic/config-6.12 ||
    printf '# CONFIG_SHORTCUT_FE is not set\n' >> target/linux/generic/config-6.12
grep -q CONFIG_NF_CONNTRACK_CHAIN_EVENTS target/linux/generic/config-6.12 ||
    printf '# CONFIG_NF_CONNTRACK_CHAIN_EVENTS is not set\n' >> target/linux/generic/config-6.12

rsync -a "$project/files/" files/
sed -i '/^root:/s@:[^:]*$@:/usr/bin/zsh@' package/base-files/files/etc/passwd
chmod +x files/usr/sbin/network-setup files/etc/uci-defaults/zz-bios-bypass

if [[ ! -f .bios-feeds-installed ]] || ! cmp -s "$project/sources.lock" .bios-feeds-installed; then
    ./scripts/feeds update -a
    ./scripts/feeds install -a
    cp "$project/sources.lock" .bios-feeds-installed
fi
cp "$project/build.config" .config
make defconfig
while read -r item; do
    if ! grep -Fxq "$item" .config; then
        echo "Required build option did not resolve: $item" >&2
        exit 1
    fi
done < <(grep -E '^(CONFIG_PACKAGE_.*=y|CONFIG_(GRUB_IMAGES|TARGET_ROOTFS_EXT4FS)=y|CONFIG_TARGET_ROOTFS_PARTSIZE=1024)$' "$project/build.config")
grep -Fxq '# CONFIG_GRUB_EFI_IMAGES is not set' .config
grep -Fxq '# CONFIG_TARGET_ROOTFS_SQUASHFS is not set' .config
grep -Fxq 'CONFIG_VIRTIO_NET=y' target/linux/x86/64/config-6.12

if [[ ${1:-} == configure ]]; then
    exit 0
fi
make -j"$jobs" download
compile_firmware
