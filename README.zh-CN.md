<div align="center">

# ipsec-ui

**带网页面板的 IPsec VPN 服务器，一个容器全搞定。**<br>
iPhone、Mac、Windows 用系统自带的 VPN 就能连，路由器可以把整个局域网接进来。

[![CI](https://github.com/curtisatiwatt/ipsec-ui/actions/workflows/ci.yml/badge.svg)](https://github.com/curtisatiwatt/ipsec-ui/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/curtisatiwatt/ipsec-ui?color=6741d9)](https://github.com/curtisatiwatt/ipsec-ui/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-6741d9)](LICENSE)
![Platforms](https://img.shields.io/badge/linux-amd64%20%7C%20arm64-6741d9)

[English](README.md) · **简体中文**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark-zh.png">
  <img src="docs/images/overview-zh.png" alt="电脑上的概览页，和新 iPhone 打开的设置页" width="900">
</picture>

</div>

## 能做什么

- **大多数设备不用装任何软件。** iOS、iPadOS、macOS、Windows 都自带 IKEv2，安卓装免费的 strongSwan 应用。
- **一分钟配好一台设备。** 添加设备、扫二维码、安装描述文件。电脑和路由器有现成的脚本，或者照着表格填。
- **不只连设备，还能连整个网络。** 办公室、车辆、机器设备可以用站点到站点接入，OpenWrt 和映翰通（InHand）路由器有逐项说明。
- **老路由器也能用。** 不支持 IKEv2 的走 L2TP/IPsec，Teltonika 有逐个字段的填写说明。
- **每台设备地址固定**，摄像头永远在 `10.86.1.23`，不用到处找。
- **哪些流量走 VPN 由你决定。** 可以像大多数 VPN 那样全部都走，也可以只走访问自己网络的流量。所有设备[点一下](#全局还是分流)一起改，也可以让某一台单独不同。
- **服务器后面的其他网段、自己的 DNS、设备互相隔离**，都在面板里点一下就行。
- **手机丢了一键锁掉。** 它的连接马上断开，其他人不受影响。
- **面板好用。** 中文和英文、浅色和深色，手机上也顺手；还可以给同事开只能管理电脑和手机的账号。
- **小巧、不乱动系统。** 下载约 30 MB，内存约 60 MB，不需要特权模式，不占用主机网络，不修改服务器上的任何东西。

**有了 WireGuard，为什么还要 IPsec？** 如果每台设备都能装应用，WireGuard 更简单。IPsec 适合剩下的情况：想直接用系统自带的 VPN，或者路由器、防火墙、工业设备只支持 IPsec。

## 快速开始

需要一台装好 [Docker](https://docs.docker.com/engine/install/) 的 Linux 服务器，有公网 IPv4 地址（或者前面的路由器能转发两个端口）。一行命令：

```bash
mkdir -p ~/ipsec-ui && cd ~/ipsec-ui && curl -fsSLO --retry 5 https://raw.githubusercontent.com/curtisatiwatt/ipsec-ui/main/compose.yaml && docker compose up -d --wait; docker compose logs
```

（当前用户没有 Docker 权限的话，两处 `docker` 前面都加 `sudo`。）最后几行会显示面板的初始密码。然后：

1. 打开 **`https://你的服务器:9500`**。浏览器会提示证书不受信任，因为证书是服务器自己签的，选择继续访问。
2. 用 `admin` 登录，回答两个问题：设备怎么找到这台服务器，哪些流量走 VPN。
3. 添加设备。配手机的话，在设备页面生成二维码，用手机相机扫一下（不要用微信扫），照着步骤做就行。

> [!TIP]
> 有域名就用域名当服务器地址。以后换服务器只要改一条 DNS 记录，所有设备照常能用。

## 需要开放的端口

| 端口 | 对谁开放 | 用途 |
|---|---|---|
| **UDP 500** | 所有人 | IPsec：密钥交换 |
| **UDP 4500** | 所有人 | IPsec：加密后的流量 |
| **TCP 9500** | 尽量只对自己 | 面板 |

- **云服务器**：在云厂商的防火墙（安全组、安全列表、网络防火墙）里放行。服务器本机不用管，Docker 会自己放行，`ufw` 也拦不住它。
- **放在家里**：在路由器上把 UDP 500 和 UDP 4500 转发到这台服务器。
- **不需要开**：UDP 1701（L2TP 只接受 IPsec 里面的），也不需要放行 ESP、AH 协议。
- 面板可以换端口，也可以完全不对公网开放，见[设置](#设置)。连上 VPN 后，面板始终在 `https://10.86.1.1:9500`。

UDP 500 和 4500 是 IPsec 标准规定的，不能改，所以一个地址只能跑一个 IPsec 服务器。如果这台机器上已经有一个，先停掉它。

## 地址规划

所有地址都在一个网段里，`10.86.0.0/16`：

| 网段 | 用途 |
|---|---|
| `10.86.0.0/24` | 容器自己的 Docker 网络 |
| `10.86.1.0/24` | IKEv2 设备，服务器自己是 `10.86.1.1` |
| `10.86.2.0/24` | L2TP 设备 |

选它是因为常见的软件都不在这里：

| 网段 | 谁在用 |
|---|---|
| `192.168.0.0/16`、`10.0.0.0/24`、`10.1.x.x` | 家里和办公室的局域网 |
| `172.16.0.0/12`、`192.168.0.0/16` | Docker |
| `10.8.0.0/24` | OpenVPN、wg-easy |
| `10.13.13.0/24`、`10.66.66.0/24` | linuxserver/wireguard、wireguard-install |
| `192.168.42.0/24`、`192.168.43.0/24` | hwdsl2/ipsec-vpn-server |
| `100.64.0.0/10` | Tailscale |
| `10.42.0.0/15`、`10.96.0.0/12`、`10.244.0.0/16` | k3s 和 Kubernetes |
| `10.88.0.0/16`、`10.89.0.0/16` | Podman |
| `10.0.0.0/16`、`172.31.0.0/16`、`10.128.0.0/9` | Azure 和 Oracle、AWS、Google Cloud 的默认网络 |

你的网络里正好用了 `10.86`？请在**添加设备之前**设置 `VPN_PREFIX`，因为设备地址会跟着变。服务器的地址也一样：改成 `10.87`，它就是 `10.87.1.1`。

## 连接设备

每台设备在面板里都有自己的页面，里面有对应系统的文件和步骤。

| 设备 | 客户端 | 怎么配 |
|---|---|---|
| iPhone、iPad、Mac | 系统自带 | 描述文件（`.mobileconfig`），扫码或下载 |
| Windows 10、11 | 系统自带 | 脚本（`.cmd`），双击就好 |
| 安卓 | 免费的 [strongSwan 应用](https://play.google.com/store/apps/details?id=org.strongswan.android) | 配置文件（`.sswan`），扫码或下载 |
| Linux | strongSwan 或 NetworkManager | Shell 脚本 |
| 路由器，连同后面的网络 | IKEv2 站点到站点 | 照着填，OpenWrt 有脚本 |
| 不支持 IKEv2 的路由器 | L2TP/IPsec | 照着填 |

实测过：macOS 15、Windows Server 2025 和 2022（与 Windows 11 和 10 同源）、安卓 15、Debian 13、Ubuntu 24.04、Fedora 45、OpenWrt 24.10 和 25.12。

<table>
<tr>
<td width="50%"><img src="docs/images/device-zh.png" alt="设备页面：登录信息、各系统的步骤、二维码"></td>
<td width="50%"><img src="docs/images/router-zh.png" alt="站点到站点路由器的页面：要在路由器里填的内容"></td>
</tr>
<tr>
<td><img src="docs/images/devices-zh.png" alt="设备列表"></td>
<td><img src="docs/images/settings-zh.png" alt="设置：分流或全局、其他网段、DNS、L2TP"></td>
</tr>
</table>

<div align="center">
<img src="docs/images/phone-zh.png" alt="手机上的概览、设备列表和设置页" width="820">
</div>

## 全局还是分流

| | 哪些流量走 VPN | 适合 |
|---|---|---|
| **全部流量**（全局，默认） | 所有上网流量，加上你自己的网络 | 连公共 Wi-Fi，或者想让网站看到服务器的地址 |
| **只走 VPN 内部流量**（分流） | 你自己的网络和其他设备 | 访问办公室或摄像头，平时上网的速度不受影响 |

<div align="center">
<img src="docs/images/switch-zh.png" alt="概览页上的开关，以及单台设备页面里的选项" width="640">
</div>

- **所有设备一起改**：在概览页点一下。
- **只改一台**：在这台设备的页面里选。比如手机全部走 VPN，办公电脑只走访问办公室的流量。
- **第一次启动之前**：在 `.env` 里写 `VPN_MODE=split`。
- **命令行**：`docker exec ipsec-ui vpn mode split`，只改一台用 `docker exec ipsec-ui vpn mode split office-pc`。

设备下次连接时自动生效。从全局改成分流时，还在把全部流量发进 VPN 的设备会被断开，不然它们会上不了网。

## 设置

大部分设置都在面板里。少数几项要在容器启动前确定，写进 `compose.yaml` 旁边名为 `.env` 的文件，改完运行 `docker compose up -d`。

| 变量 | 默认值 | 说明 |
|---|---|---|
| `VPN_HOST` | 在面板里填 | 设备要连接的域名或 IPv4 地址 |
| `ADMIN_PASSWORD` | 随机生成，见日志 | `admin` 的初始密码，至少 10 个字符，用单引号括起来；以后再改没有作用 |
| `VPN_MODE` | `full` | 设备的哪些流量走 VPN：`full`（全局）或 `split`（分流）；只在第一次启动时有用，见[上文](#全局还是分流) |
| `PANEL_PORT` | `9500` | 面板端口；写成 `127.0.0.1:9500` 就不对公网开放 |
| `VPN_PREFIX` | `10.86` | 所有 VPN 地址的前两段：`10.x`、`172.16` 到 `172.31`，或 `192.168` |
| `BEHIND_PROXY` | | 面板的 HTTPS 由反向代理负责时填 `1` |
| `PANEL_CERT`、`PANEL_KEY` | | 面板用你自己的证书：容器里的路径 |
| `TZ` | `UTC` | 日志的时区 |

<details>
<summary><b>面板放在反向代理后面</b>（Caddy、nginx、Traefik）</summary>

<br>`.env` 里写：

```ini
BEHIND_PROXY=1
PANEL_PORT=127.0.0.1:9500
```

这时面板在这个端口上只提供明文 HTTP，只给代理用。Caddy 这样写就够了：

```
vpn-panel.example.com {
    reverse_proxy 127.0.0.1:9500
}
```

其他代理需要传递 `Host` 和 `X-Forwarded-For` 两个请求头。代理只能转发面板，UDP 500 和 4500 要直接到容器。

**代理自己也在容器里？** 那它访问不到服务器的 `127.0.0.1`。上面两行照写，再用 `compose.override.yaml` 把 ipsec-ui 接进代理的网络，让代理转发到 `ipsec-ui:9500`：

```yaml
services:
  ipsec-ui:
    networks: [vpn, proxy]

networks:
  proxy:
    external: true          # 这里叫 proxy，换成你的代理所在网络的名字
```

这样一来，用全局模式的 VPN 设备也能访问这个网络里的其他容器。
</details>

<details>
<summary><b>面板只能通过 VPN 访问</b></summary>

<br>先连上一台设备，然后在 `.env` 里写 `PANEL_PORT=127.0.0.1:9500`，运行 `docker compose up -d`。之后只有 VPN 里的设备能打开面板，地址是 `https://10.86.1.1:9500`。万一把自己锁在外面，用 `ssh -L 9500:127.0.0.1:9500 你的服务器`，再打开 `https://localhost:9500`。

这样做以后，二维码和设置链接在外网就打不开了，请改在面板里下载文件。
</details>

<details>
<summary><b>面板使用自己的证书</b></summary>

<br>用 `compose.override.yaml` 挂载进去：

```yaml
services:
  ipsec-ui:
    volumes:
      - /etc/letsencrypt:/certs:ro
```

再在 `.env` 里写上文件路径：

```ini
PANEL_CERT=/certs/live/vpn.example.com/fullchain.pem
PANEL_KEY=/certs/live/vpn.example.com/privkey.pem
```

证书续期后一小时内自动生效。VPN 本身仍然用自己的证书颁发机构，设备安装描述文件时就会带上。
</details>

## 日常操作

```bash
docker compose pull && docker compose up -d       # 更新
docker compose logs -f                            # 看设备连接的过程，连不上时看原因
docker exec ipsec-ui vpn status                   # 谁在线
docker exec ipsec-ui vpn add alice-iphone         # 面板能做的，命令行也能做
docker exec ipsec-ui vpn add warehouse --site 192.168.50.0/24
docker exec -it ipsec-ui vpn panel-password       # 忘了面板密码
```

- **备份**：复制放着 `compose.yaml`、`.env` 和 `data/` 的整个目录，例如 `sudo cp -a ~/ipsec-ui ~/ipsec-ui-backup`，全部内容都在里面。其中有私钥和密码，所以 `data/` 属于 root，备份也要同样保管好。
- **换服务器**：把备份放过去，运行 `docker compose up -d`，再改 DNS 记录。
- **更新**：镜像每周重新构建一次，带上 Alpine Linux 的安全修复，你的数据一直兼容。`compose.yaml` 固定在第 1 版：将来如果有需要你动手的第 2 版，不会自动装上。
- **卸载**：`docker compose down --rmi all`，再 `sudo rm -r ~/ipsec-ui`。服务器上没有其他改动。

## 安全

- **IKEv2 设备**使用 AES-256-GCM 或 ChaCha20-Poly1305，配合 SHA-2 和现代的密钥交换。设备发送任何信息之前，服务器先用证书证明自己；每台设备有自己的随机密码。
- **站点到站点路由器**每台一个密钥，拿着别的密钥冒充不了。
- **不会有明文流出。** 发给某台设备的数据要么走它的隧道，要么直接丢弃，设备掉线的瞬间也一样。
- **设备只能访问你选定的范围。** 分流时，只有其他设备、面板和你添加的网段，服务器上的其他服务碰不到。全局时，服务器自己能访问的都能访问，唯独云厂商存放服务器凭据的那个地址除外。
- **L2TP/IPsec** 是给老设备准备的，所有设备共用一个密钥，算法也较弱。没有这种路由器就在设置里关掉。
- **面板**以普通用户身份运行，没有任何网络权限。旁边有一个小程序只接受固定的几条命令，并检查每个参数。登录有频率限制，密码用 scrypt 保存。流量怎么走，只有管理员能改。
- **容器**只多要一个权限 `NET_ADMIN`，而且只作用于它自己的网络。文件系统只读，里面的软件全部来自 Alpine 的签名软件包。
- **看好 `data` 目录。** 设备密码在里面是明文，因为各系统自带的登录方式（MSCHAPv2）要求如此。只有 root 能读，备份也要同样对待。

发现漏洞？请[私下报告](SECURITY.md)。

## 限制

- 只支持 IPv4，隧道内外都是。用全局模式时，设备走 IPv6 的流量不经过 VPN。安卓应用会直接拦掉这部分；这写在它的配置文件里，所以在全局和分流之间切换后，要重新导入配置文件。
- 每台服务器最多 190 台设备，站点到站点路由器不限。一个登录名对应一台设备：同一个登录名再连一次，会顶掉前一个。
- 同一个公网地址后面只能有一台 L2TP 设备，这是 L2TP/IPsec 本身的限制，IKEv2 没有这个问题。
- L2TP 需要内核模块，有些精简的云内核没有。缺少时面板会提示，IKEv2 和站点到站点不受影响。
- 面板里的改动，设备下次连接时就会生效。只有换了服务器地址、VPN 名称或设备密码，才要重新安装描述文件或运行脚本。
- Windows 最多从服务器接收约 30 个网段，超出的那些会写在日志里。
- 只适合 Linux 服务器。Mac 或 Windows 上的 Docker Desktop 可以看看面板，不能当 VPN 服务器用。

## 常见问题

<details>
<summary><b>启动时提示 “address already in use”</b></summary>

<br>UDP 500 或 4500 被别的程序占用了，通常是 strongSwan 或 Libreswan。用 `sudo ss -ulpn | grep -E ':(500|4500) '` 看是谁，然后停掉并禁用，例如 `sudo systemctl disable --now strongswan strongswan-starter`。
</details>

<details>
<summary><b>提示 “Pool overlaps with other one on this address space”</b></summary>

<br>已经有别的 Docker 网络用了 `10.86.0.0/24`。在 `.env` 里把 `VPN_PREFIX` 改成别的，例如 `10.87`。
</details>

<details>
<summary><b>设备连不上</b></summary>

<br>运行 `docker compose logs -f`（或者打开面板里的“日志”），再连一次。

- **日志里什么都没有**：数据包没到服务器。检查云厂商防火墙或路由器里的 UDP 500 和 4500。有些酒店和访客网络会屏蔽 IPsec，换成手机流量对比一下。
- **“no EAP key found” 或 “EAP method failed”**：用户名或密码不对，或者设备已停用。
- **“no proposal chosen”**：路由器只提供了过时的加密方式。在路由器里选 AES-256、SHA-256 和 DH 14。
- **iPhone 或 Mac 提示“鉴定失败”**，而且服务器地址改过：重新安装描述文件。
- **Windows 错误 13801、13868 或 809**：分别是没有证书、加密设置不匹配、端口被拦。前两个运行面板里的脚本就能解决。
- **Windows 不让运行这个脚本**：右键点它，选“属性”，勾上“解除锁定”。
</details>

<details>
<summary><b>连上了，但什么都访问不了</b></summary>

<br>

- 要访问的网段填在“设置 → 服务器后面的其他网段”里了吗？
- 要访问的是服务器本身（例如 SSH）？在同一个地方加上 `10.86.0.1/32`。VPN 里的 `10.86.1.1` 只是面板。
- 你现在所在的网络，和要访问的网络是不是同一个网段？两边都是 `192.168.1.0/24` 就互相看不见，需要改掉其中一个。
- 服务器所在局域网里的设备不用加回程路由，它们看到的流量来自服务器。
- 站点到站点路由器后面的网络：在路由器防火墙里放行 VPN 和局域网之间的流量，不要做 NAT。
</details>

<details>
<summary><b>L2TP 显示“不可用”</b></summary>

<br>内核没有加载 L2TP 支持。先试 `sudo modprobe l2tp_ppp`；如果提示找不到模块，Ubuntu 上用 `sudo apt install linux-modules-extra-$(uname -r)` 装上。然后运行 `docker compose restart`。
</details>

## 工作原理

```mermaid
flowchart LR
    phone[iPhone、Mac、Windows、安卓] -- "IKEv2" --> charon
    site[路由器和它的局域网] -- "IKEv2 站点到站点" --> charon
    old[老路由器] -- "IPsec 里的 L2TP" --> charon
    you[你的浏览器] -- "HTTPS 9500" --> panel
    subgraph container [容器 ipsec-ui]
        charon[strongSwan] --> xl2tpd[xl2tpd + pppd]
        panel["面板<br>nginx、Flask<br>普通用户"] -- "固定的命令<br>unix socket" --> agent["后台程序<br>root"]
        agent -- "VICI" --> charon
        agent --> xl2tpd
        agent --> firewall[iptables]
        agent --- data[(data/)]
    end
```

全部配置只有一个文件 `data/config.json`，其余内容都由后台程序从它生成：连接和密钥通过 strongSwan 自己的接口送进去，防火墙规则一次性整体替换。所以在面板里改设置立刻生效，能不断开的都不会断开。哪些流量走 VPN，由服务器在设备每次连接时告诉它。Windows 不看 IKEv2 里的这一部分，而是另外发一条 DHCP 消息来问，由后台程序回答。

## 开发

欢迎贡献，特别是新的语言，见 [CONTRIBUTING.md](CONTRIBUTING.md)（英文）。端到端测试会启动真实的容器，再用真实的客户端去连：在 NAT 后面、用 L2TP、站点到站点，并检查谁能访问谁：

```bash
python3 tests/e2e/run.py
```

[还有一个测试](.github/workflows/clients.yml)会在真正的 Windows 和安卓上打开面板给出的文件，连上 VPN 逐项检查。

## 许可证

[MIT](LICENSE)。镜像里包含 [Alpine Linux](https://alpinelinux.org) 打包的 [strongSwan](https://www.strongswan.org)、[xl2tpd](https://github.com/xelerance/xl2tpd)、[ppp](https://ppp.samba.org)、[nginx](https://nginx.org)、[Flask](https://flask.palletsprojects.com) 和 [libqrencode](https://fukuchi.org/works/qrencode/)，以及 [Tabler](https://tabler.io)，各自遵循自己的许可证。本项目与它们没有从属关系。
