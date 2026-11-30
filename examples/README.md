# tinc 单文件组网 Demo

**只改 `config.toml` 里三个 `[要改]` 处，两台机器跑 `tinc up --config config.toml` 就能互通。**
不需要交换公钥、不写 host 文件、不维护脚本。

## 运行

```bash
# 第一台
tinc -n mynet up --config ./config.toml

# 第二台（把三个 [要改] 改成它的值，Secret 一样）
tinc -n mynet up --config ./config.toml

# 查看学到的子网
tinc -n mynet dump subnets

# 停止
tinc -n mynet down
```

## 生成的文件（首次 `up` 自动产生）

```
~/.tinc/mynet/
├── tinc.conf           # 给 tincd 读的配置（含 InterfaceAddress、Bridge、RouteSubnets）
├── ed25519_key.priv    # 自动生成的长期密钥
├── rsa_key.priv        # 兼容用的备用密钥（不常用）
└── hosts/
    └── <Name>          # 自己的公钥，用于对端 TOFU（Trust On First Use）
```

**没有** `tinc-up` / `tinc-down` / `subnet-up` / `subnet-down` 脚本。

## 为什么不需要脚本？

- **VPN 接口地址** → `InterfaceAddress` 写进 `tinc.conf`，tincd 自己 `ip addr add`
- **桥接模式** → `Bridge = br-lan` 写进 `tinc.conf`，tincd 自己 `ip link set master`
- **学到的路由** → `RouteSubnets = yes`，tincd 直接 `ip route replace/del`，无 `subnet-up` 脚本
- **NAT 穿透、心跳、重连** → 都是 tincd 内置行为

只要内核有 `tun`（router）或 `tap`（switch）且能跑 `ip` 命令，零脚本可用。

## 为什么不需要交换公钥？

```
Secret = "same-password"
```

首次握手时，tincd 算 `HMAC-SHA512(secret, name + pubkey)` 把证明挂在 ID 报文里。对端验证通过即学到公钥并写入 `hosts/<Name>`（TOFU）。第二次连上直接对比指纹。

- 密码改了 → 旧节点全部拒连（必须删掉 `hosts/<Name>` 重建）
- 密钥被偷但密码没漏 → 攻击者也伪造不了 HMAC

## 通告路由（AdvertiseRoutes）

```
AdvertiseRoutes = yes
AdvertiseInterface = eth0      # 只看这个接口，留空=全接口（除 lo）
AdvertiseInterval = 30         # 秒，地址删掉后下一轮自动撤回
```

- 本机 `eth0` 上有 `192.168.50.0/24` → 自动 `ADD_SUBNET` 泛洪全网
- 对端 tincd 收到 → 装入内核路由表 `ip route replace 192.168.50.0/24 dev tincX`
- `eth0` 上地址删了 → 下一轮扫描发 `DEL_SUBNET` → 对端 `ip route del`

完全不写 `Subnet` 配置、不跑脚本、不依赖 `subnet-up`。

## 典型两台机器

```toml
# 机器 A
[node]
Name = alice
Address = 10.44.0.1/24
[network]
Secret = "team-vpn-2024"
Port = 655
Mode = router
AdvertiseRoutes = yes
AdvertiseInterface = eth0
[peer]
Name = bob
Address = 203.0.113.20:655
```

```toml
# 机器 B
[node]
Name = bob
Address = 10.44.0.2/24
[network]
Secret = "team-vpn-2024"    # 必须一样
Port = 655
Mode = router
[peer]
Name = alice
Address = 198.51.100.10:655
```

各自 `tinc -n mynet up --config config.toml`，`ping 10.44.0.2` 即通。

## 常见坑

| 现象 | 原因 | 解决 |
|------|------|------|
| `Could not add a route` | VPN 接口还没 up | 已在代码里自动 `ip link set up` |
| `Address already in use` | 残留 tincd 占端口 | `pkill -x tincd` 后再起 |
| 对端学不到路由 | `AdvertiseInterface` 写错/接口没地址 | `ip -br addr show eth0` 确认 |
| 密码改了连不上 | 旧 `hosts/` 指纹冲突 | `rm -rf ~/.tinc/mynet/hosts/*` 两边都删 |
| switch 模式不通 | 需 `tap` 且进桥 | `Mode = switch` + `Bridge = br-lan` |

## 文件清单

```
config.toml          # ← 只改这个
README.md            # 这个文件
```

其余全是运行时自动生成、自动维护，不用碰。