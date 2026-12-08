# ImmortalWrt 25.12.2 x86-64 BIOS 旁路由

[![固件构建](https://github.com/zsyn666/X86_immortalwrt_25.12/actions/workflows/build-bios.yml/badge.svg)](https://github.com/zsyn666/X86_immortalwrt_25.12/actions/workflows/build-bios.yml)

面向虚拟机的单网口旁路由固件，使用 ImmortalWrt 25.12.2、Legacy BIOS 和 1 GiB ext4 根分区。首次启动从本地控制台选择 DHCP 或静态 IPv4。LuCI 默认使用简体中文和 7dollar 主题，root 登录 Shell 为 Zsh。

## 下载和校验

打开 [GitHub Actions](https://github.com/zsyn666/X86_immortalwrt_25.12/actions/workflows/build-bios.yml)，选择成功的构建，下载 **Artifacts** 下以 `immortalwrt-25.12.2-x86-64-bios-` 开头的压缩包。解压后可用以下文件。

| 文件 | 用途 |
| --- | --- |
| `immortalwrt-25.12.2-x86-64-generic-ext4-combined.img.gz` | Legacy BIOS 虚拟机整盘镜像 |
| `SHA256SUMS` | 镜像 SHA-256 |
| `packages.manifest` | 镜像中的软件包和版本 |
| `first-boot.zh-CN.md` | 首启与维护说明 |
| `console-zh-1-r1.apk` 和配套 `.sha256` | 旧版镜像的 VGA 中文补丁 |

在 Linux 终端校验并解压镜像。在 Windows 上也可以用 `Get-FileHash -Algorithm SHA256` 计算校验值，再与 `SHA256SUMS` 比较。

```sh
sha256sum -c SHA256SUMS
gzip -dk immortalwrt-25.12.2-x86-64-generic-ext4-combined.img.gz
```

## 创建虚拟机

| 项目 | 设置 |
| --- | --- |
| 机器架构 | x86-64 |
| 固件 | Legacy BIOS 或 SeaBIOS |
| 启动盘 | 导入解压后的 `.img`，选择现有磁盘作为启动盘 |
| 网卡 | 一张 VirtIO 网卡，接入管理 LAN 或隔离测试网络 |
| 初始资源 | 可从 2 vCPU、1 GiB RAM 开始，按服务负载调整 |

需要 QCOW2 磁盘时，可以先转换。

```sh
qemu-img convert -f raw -O qcow2 immortalwrt-25.12.2-x86-64-generic-ext4-combined.img immortalwrt-bios.qcow2
```

### 首次启动和设置网络

1. 打开虚拟机本地控制台，按回车进入菜单。镜像在选择前无预设 IPv4 管理地址，也不会主动申请 DHCP 租约。
2. 选择 **DHCP 自动获取**或**静态 IPv4**。静态模式填写 IPv4/CIDR、同网段网关及 DNS。选择退出可以保持待配置状态，稍后运行 `network-setup`。
3. 按提示设置 root 密码。成功后从同一管理网访问控制台显示的 HTTPS 地址。首次连接使用设备自签名证书。
4. 主路由继续提供 DHCP 和 IPv6 路由通告。已确认的配置在重启后生效。若应用失败，菜单会恢复上一次有效的网络配置。

部署旁路由时，先只给一台测试客户端指定旁路由作为网关或 DNS，确认联网和分流符合预期后再扩大范围。透明分流需要客户端流量实际经过旁路由。

## 预装服务

| 组件 | 默认行为与用法 |
| --- | --- |
| **Turbo ACC** | 独立 LuCI 页面，默认关闭。软件流量分载和 Shortcut-FE 互斥。每次切换后使用新连接复测代理和 DNS。 |
| **AdGuard Home** | 默认关闭。完成向导后可把客户端 DNS 指到旁路由。镜像已加入直连 DoH 兜底及带健康检查的 DNS 接管开关。 |
| **Nikki / Mihomo** | 导入配置后启用。默认关闭 IPv4、IPv6 DNS 劫持，备用 DNS 使用直连 DoH。 |
| **Lucky** | 提供中文 LuCI 入口。按需启用服务并单独配置公网访问规则。 |
| **WireGuard** | 预装内核模块、`wireguard-tools` 和 `luci-proto-wireguard`。在「网络 → 接口」配置密钥和对端。 |
| **网络唤醒** | 预装 `luci-app-wol`、`luci-i18n-wol-zh-cn` 和 `etherwake`。例如使用 `etherwake -i br-lan <MAC>` 在同一二层网络发送唤醒帧。 |
| **主题和控制台** | 默认 7dollar，可切换 Bootstrap。VGA 字库覆盖首启菜单及 `network-setup` 提示。查看其他中文文本可使用带中文字体的 SSH 或串口终端。 |

### AdGuard Home 与 Nikki

1. 在 LuCI 的「服务 → AdGuard Home」启用服务并完成初次设置。若要让 AdGuard Home 监听 53，可先把 dnsmasq 的 DNS 监听改到其他端口。旁路由的 LAN DHCP 默认关闭。
2. 向导可先创建名为 `root` 的临时 AdGuard Home 账户，再从设备的 SSH 或虚拟机控制台运行 `adguard-root-sync`。输入当前 OpenWrt root 密码后，命令验证该密码，并在 AdGuard Home 中保存独立的 bcrypt 哈希。默认创建设备自己的 HTTPS 证书，管理端口为 `3443`。若已有 HTTPS 设置，命令保留现有端口和证书。
3. 日后改动 OpenWrt root 密码时，再运行一次 `adguard-root-sync`。镜像中没有统一管理密码。
4. 需要替经过旁路由的客户端接管 IPv4 普通 DNS 时，在 LuCI 启用「接管局域网 DNS」。默认关闭。AdGuard Home 在 LAN 地址的 53 端口提供 TCP 和 UDP 服务且探测解析成功时，才安装重定向。探测失败时自动撤下，服务恢复后重新安装。

新建的 AdGuard Home 配置并行查询本机 Nikki DNS（`127.0.0.1:1053`）、阿里 DNS（`https://223.5.5.5/dns-query`）和 DNSPod（`https://120.53.53.53/dns-query`）。两条直连 DoH 同时用于兜底，单次上游超时为 3 秒，AdGuard Home 在 Nikki 尚未就绪时也能解析。Nikki 的订阅混入配置也使用直连 DoH，避免备用 DNS 依赖代理组。旧镜像升级保留已有配置文件，其中的自定义 DNS 上游需要按需更新。

## 旧镜像的 VGA 中文修复

把补丁和校验文件放到旧虚拟机的 `/tmp`，以 root 执行以下命令。旧镜像缺少本次构建的 APK 信任密钥，因此先校验补丁，再对这一次离线安装允许未受信任的签名。

```sh
cd /tmp
sha256sum -c console-zh-1-r1.apk.sha256 &&
    apk add --no-network --allow-untrusted /tmp/console-zh-1-r1.apk
```

回到 VGA 控制台。如果仍停在旧菜单，按 `3` 和回车退出，再运行 `/usr/sbin/console-zh && network-setup`。也可以重新进入登录 Shell 自动加载字库。

## 自动构建

GitHub Actions 在 `main` 上推送源码或工作流变更、推送 `v*` 标签时自动编译，也可在 **Actions → Build ImmortalWrt x86-64 BIOS → Run workflow** 手动启动。拉取请求执行脚本语法检查。编译和 QEMU 验收都通过后，工作流才上传镜像。构建失败时可下载对应日志。

[sources.lock](sources.lock) 固定 ImmortalWrt、feeds、Turbo ACC、Nikki、Lucky 和主题的源码提交。[build.config](build.config) 声明目标、镜像格式和预装组件。Shortcut-FE 使用 6.12 内核补丁，内核、模块与固件由同一次构建生成。工作流使用 GitHub 托管 Ubuntu runner，仓库无需配置登录凭据或访问任意私人测试机的密钥。

## 本地构建

在大小写敏感的 Linux 文件系统上以普通用户构建。WSL 用户可把仓库和构建目录放在 Linux 文件系统中。预留至少 **35 GiB** 可用空间。Ubuntu 24.04 的依赖安装清单与 CI 一致。 [构建工作流](.github/workflows/build-bios.yml)

```sh
git clone https://github.com/zsyn666/X86_immortalwrt_25.12.git
cd X86_immortalwrt_25.12
BUILD_WORKDIR=/var/tmp/immortalwrt-25.12.2-bios BUILD_JOBS=4 bash build.sh
```

`bash build.sh configure` 下载锁定源码、准备 feeds 并校验配置，可用于排查依赖或补丁。完整构建的输出位于 `$BUILD_WORKDIR/candidate/`。修改中文菜单文案后，可用 GNU Unifont 16.0.04 的 `unifont_all-16.0.04.hex.gz` 重新生成字库。 [GNU Unifont 16.0.04](https://ftp.gnu.org/gnu/unifont/unifont-16.0.04/)

```sh
python3 make-console-font.py unifont_all-16.0.04.hex.gz console-zh/src/font.h
```

## 验收

安装 QEMU x86、qemu-img、curl 和 OpenSSH 客户端后，可在本地运行与 CI 相同的隔离测试。测试使用临时写时复制磁盘。有可用的 KVM 时，可以给各脚本加 `--kvm`。

```sh
image=/var/tmp/immortalwrt-25.12.2-bios/candidate/immortalwrt-25.12.2-x86-64-generic-ext4-combined.img.gz
python3 smoke.py "$image"
python3 test-applications.py "$image"
python3 test-forwarding.py "$image" --with-nikki
```

- `smoke.py` 检查 SeaBIOS 启动、未配置状态、DHCP 和静态 IPv4、重启、SSH 默认 Zsh、LuCI、WireGuard 握手与网络唤醒发包。
- `test-applications.py` 检查 AdGuard Home 的备用 DNS、过滤、接管开关与健康检查、root 凭据的 HTTPS 登录，以及 Lucky 本地管理页。
- `test-forwarding.py` 让两端流量实际经过旁路由，检查软件分载和 Shortcut-FE 的转发计数，并复测 Nikki 分流与 AdGuard Home DNS。
- VGA 中文可直接在虚拟机画面检查。实体设备能否被唤醒需要在实际二层网络验证。

## 上游和许可

- 使用 ImmortalWrt 源码和上游 feeds。参考 WukongDaily 的工作流触发与产物下载方式。 [ImmortalWrt](https://github.com/immortalwrt/immortalwrt) · [WukongDaily ImageBuilder](https://github.com/wukongdaily/ImmortalWrt-ImageBuilder)
- 第三方组件来源及固定提交见 [sources.lock](sources.lock)。仓库脚本和文档沿用 [MIT](LICENSE)，组件、固件内软件包及 [GNU Unifont 派生字库](console-zh/src/OFL.txt) 各自遵循上游许可。
