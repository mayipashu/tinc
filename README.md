# tinc（fork 版）

这是一个基于 tinc 1.1pre18 的 fork，在保留官方 tinc 全部能力的基础上，做了面向
OpenWrt/ImmortalWrt 组网的简化：**单文件配置、共享密钥组网、自动通告路由、只走 TCP、
二层交换**。目标是一句话就能拉起一个节点，不用再逐个维护 `tinc.conf` + `hosts/` + 脚本。

## fork 新增能力

- **单文件配置 `tinc up --config config.toml`**
  把 `tinc.conf`、`hosts/`、`tinc-up` 全部收敛到一个 TOML 文件，`tinc up` 负责生成
  密钥、物化配置目录、写网卡地址、启动 `tincd`。

- **共享密钥组网（`Secret`）**
  全网只要写同一个密码就能互相认证，靠 HMAC-SHA512(secret, 名字+公钥) 做 TOFU，
  不用再手动交换公钥。

- **自动通告本机网段（`AdvertiseRoutes`）**
  自动把本机接口上的网段（如局域网 `192.168.1.0/24`）通告给全网，对端自动学到路由。

- **只走 TCP（`TCPOnly`）**
  控制面和数据面复用同一条 TCP 连接，只需放行一个 TCP 端口，适合 NAT/端口受限/打洞场景。

- **自动发现对端（`txt://` / `https://`）**
  从 DNS TXT 或 HTTP(S) 拉取对端列表，省去手工配 peer。

- **二层交换 / 三层路由 / 广播** 三种模式，以及 `RouteSubnets` 静态路由。

## 快速开始（二层 switch 组网）

两台设备 A、B 要组一个二层网络，各自写一个 `/etc/tinc/config.toml`：

**A 机器：**

```toml
[node]
Name = A
Address = 10.9.0.1/24

[network]
Mode = switch
Port = 65535
Secret = 我的组网密码
TCPOnly = yes

[peer]
Name = B
Address = 203.0.113.20:65535
```

**B 机器：**

```toml
[node]
Name = B
Address = 10.9.0.5/24

[network]
Mode = switch
Port = 65535
Secret = 我的组网密码
TCPOnly = yes

[peer]
Name = A
Address = 198.51.100.10:65535
```

两台都执行：

```sh
tinc -c /etc/tinc/vpn -n vpn up --config /etc/tinc/config.toml
```

起来后互相 `ping 10.9.0.1` / `ping 10.9.0.5` 就通了。

- `switch` 模式 = 二层交换，全网像一根网线，同一个广播域。
- `Secret` 两台写一样即可，无需交换公钥。
- `TCPOnly = yes` 时只需放行 TCP 65535 端口；关掉则 TCP+UDP 都要放行。

## 三层路由（router）组网

每个节点各自带一个局域网，互相路由：

**A 机器（局域网 192.168.1.0/24）：**

```toml
[node]
Name = A
Address = 10.9.0.1/24
Subnet = 192.168.1.0/24

[network]
Mode = router
Port = 65535
Secret = 我的组网密码
AdvertiseRoutes = yes
```

**B 机器（局域网 192.168.5.0/24）：**

```toml
[node]
Name = B
Address = 10.9.0.5/24
Subnet = 192.168.5.0/24

[network]
Mode = router
Port = 65535
Secret = 我的组网密码
AdvertiseRoutes = yes

[peer]
Name = A
Address = 198.51.100.10:65535
```

`AdvertiseRoutes = yes` 会额外自动通告本机接口上的网段；`Subnet` 是手动通告的网段。
对端学到后会自动装内核路由（`RouteSubnets`）。

## 配置字段说明

```toml
[node]
Name = A                 # 节点名，全网唯一（字母/数字/_/-）
Address = 10.9.0.1/24    # 本机 VPN 地址
Subnet = 1.1.1.1/32      # 额外通告的网段，可写多行
MTU = 1400               # 可选

[interface]
Name = tinc              # 网卡名，默认 tinc
Type = tun               # tun/tap，留空按模式自动
MAC = 02:00:00:00:00:01  # 可选，固定网卡 MAC
Bridge = br-lan          # 可选，把网卡桥进局域网

[network]
Mode = router            # router / switch / hub
Port = 65535             # 监听端口
Secret = xxx             # 共享密钥
TCPOnly = yes            # 只走 TCP
AdvertiseRoutes = yes    # 自动通告本机接口网段
AdvertiseInterface = br-lan   # 只通告这个接口
AdvertiseInterval = 30        # 重扫间隔（秒）
RouteSubnets = yes       # 学到对端网段后装内核路由（router 默认开）

[peer]
Name = B                 # 对端名
Address = 1.2.3.4:65535  # 对端地址（ip:端口 或 ip 端口 或 ip）

[discovery]
URL = txt://b.example.com@B     # DNS TXT 自动发现
URL = https://example.com/nodes # HTTP(S) 自动发现
```

## 自动发现（Discovery）

不想手写 `[peer]` 时，用 discovery 从 DNS TXT 或 HTTP(S) 拉对端列表：

```toml
[discovery]
URL = txt://vpn.example.com
URL = https://vpn.example.com/nodes
```

TXT 记录 / 网页内容是一份节点清单，每节点一段：

```
Name = alice
Address = 203.0.113.10 655
Subnet = 10.42.0.1/32
Ed25519PublicKey = WcthYyo1tHLOQgrAOxfZAjqPykSdn5/V4IM48LF7uoP
```

裸的 `ip:port` TXT 记录用 `txt://域名@节点名` 指定名字。记录里带公钥，伪造记录也无法冒充对端。
详见 [doc/DISCOVERY](doc/DISCOVERY)。

## LuCI 界面

仓库里有配套的 **luci-app-tinc**（`luci-app-tinc/`），在 OpenWrt/ImmortalWrt 上提供中文
网页界面：状态总览（节点/子网/运行状态）+ 表单化配置（基本设置/高级设置，自动生成
config.toml）。

- 新版 ImmortalWrt（apk-tools）装 `luci-app-tinc_*_all.apk`
- 旧版 OpenWrt（opkg）装 `luci-app-tinc_*_all.ipk`

两个包都在 [Releases](../../releases) 里，`arch=all` 通用。

## 编译

```sh
meson setup build -Dcrypto=openssl -Dcurses=disabled -Dreadline=disabled \
  -Dzlib=enabled -Dlzo=enabled -Dlz4=disabled -Ddocs=disabled -Dtests=disabled \
  -Dsystemd=disabled -Dminiupnpc=disabled -Dtunemu=disabled
ninja -C build
```

预编译二进制（aarch64 / armv7l / mipsel / mips64el / x86_64 / Windows）在
[Releases](../../releases)。

## 版权

tinc 版权 © 1998-2022 Ivo Timmermans、Guus Sliepen <guus@tinc-vpn.org> 及其他贡献者。
本 fork 沿用 GPL-2.0-or-later，见 [COPYING](COPYING)。
