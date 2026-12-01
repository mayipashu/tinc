--[[
LuCI CBI configuration for tinc VPN
Copyright (C) 2026 tinc-one contributors
Licensed under GPL-2.0
]]--

local http = luci.http

m = Map("luci_tinc", "tinc 组网")

s = m:section(TypedSection, "tinc", "tinc 组网配置")
s.addremove = false
s.anonymous = true
s:tab("general", "基本设置")
s:tab("advanced", "高级设置")

-- ============ 基本设置 ============

sw = s:taboption("general", Flag, "enabled", "启用")
sw.rmempty = false
sw.default = "0"

name = s:taboption("general", Value, "name", "节点名称",
	"本机在组网中的名字，全网唯一（字母/数字/_/-）。对端靠它 + 密钥来识别你。")
name.placeholder = "node-a"
name.datatype = "and(maxlength(64))"

addr = s:taboption("general", Value, "address", "VPN 地址",
	"本机在 VPN 里的地址，例如 10.9.0.1/24。三层路由模式下必须填写。")
addr.placeholder = "10.9.0.1/24"
addr.datatype = "cidr4"

iface = s:taboption("general", Value, "iface", "接口名称",
	"VPN 网卡的名字，默认 tinc。多实例时改这里避免冲突。")
iface.placeholder = "tinc"
iface.datatype = "and(maxlength(15))"

mode = s:taboption("general", ListValue, "mode", "运行模式",
	"router = 三层路由（各自网段互相路由，推荐）<br>switch = 二层交换（像一根网线，全网同一广播域）<br>hub = 广播模式（最原始）")
mode.default = "router"
mode:value("router", "路由模式（router）")
mode:value("switch", "交换模式（switch）")
mode:value("hub", "广播模式（hub）")

port = s:taboption("general", Value, "port", "监听端口",
	"本机监听的端口。TCPOnly 开启时只需放行 TCP；否则 TCP+UDP 都要放行。")
port.placeholder = "65535"
port.datatype = "range(1,65535)"

secret = s:taboption("general", Value, "secret", "组网密钥",
	"全网共用这一个密码，所有节点写一样即可组网，无需手动交换公钥。")
secret.password = true
secret.placeholder = "my-vpn-secret"
secret.datatype = "and(maxlength(128))"

tcponly = s:taboption("general", Flag, "tcponly", "只走 TCP",
	"开启后控制面和数据面都复用同一条 TCP 连接，只需放行一个 TCP 端口。<br>适合端口受限 / STUN 穿透场景。大流量建议关闭（走 UDP 更优）。")
tcponly.default = "1"
tcponly.rmempty = false

advert = s:taboption("general", Flag, "advertise_routes", "通告本机网段",
	"自动把本机接口上的网段（如局域网 192.168.1.0/24）通告给全网，对端自动学到路由。")
advert.default = "0"

advert_if = s:taboption("general", Value, "advertise_interface", "通告接口",
	"只通告这个接口上的网段。留空则通告除 lo 外的所有接口。")
advert_if.placeholder = "br-lan"
advert_if:depends("advertise_routes", "1")

advert_interval = s:taboption("general", Value, "advertise_interval", "通告重扫间隔（秒）",
	"定时重新扫描本机接口网段。接口地址被删掉后，下一轮自动撤回路由。")
advert_interval.placeholder = "30"
advert_interval.datatype = "range(5,86400)"
advert_interval:depends("advertise_routes", "1")

subnets = s:taboption("general", DynamicList, "subnets", "额外通告的网段",
	"手动通告的网段，每行一个，例如 1.1.1.1/32 或 192.168.1.0/24。<br>组网后全网自动学到这些网段的路由。")
subnets.placeholder = "1.1.1.1/32"
subnets.datatype = "string"

peers = s:taboption("general", DynamicList, "peers", "对端节点",
	"手工指定对端，每行一个，格式：节点名:地址:端口<br>例如：node-b:203.0.113.20:65535")
peers.placeholder = "node-b:203.0.113.20:65535"

urls = s:taboption("general", DynamicList, "discovery_urls", "自动发现地址",
	"从 DNS TXT / HTTP(S) 自动发现对端，每行一个。<br>格式：txt://域名@节点名（裸 TXT 记录时用 @ 指定名字）<br>或 https://域名/路径")
urls.placeholder = "txt://b.example.com@node-b"

-- ============ 高级设置 ============

mtu = s:taboption("advanced", Value, "mtu", "MTU",
	"VPN 接口的 MTU，默认自动协商，通常不需要改。")
mtu.placeholder = "1400"
mtu.datatype = "range(576,9000)"

iftype = s:taboption("advanced", ListValue, "type", "网卡类型",
	"tap = 二层交换（switch 模式用）<br>tun = 三层路由（router 模式用）<br>留空则按运行模式自动选择。")
iftype:value("", "自动")
iftype:value("tap", "tap（二层）")
iftype:value("tun", "tun（三层）")

mac = s:taboption("advanced", Value, "mac", "MAC 地址",
	"固定 VPN 网卡的 MAC 地址。留空则每次启动随机生成（交换模式下对端需清 ARP 缓存）。")
mac.placeholder = "02:00:00:00:00:01"
mac.datatype = "macaddr"

bridge_enable = s:taboption("advanced", Flag, "bridge_enabled", "桥接到局域网",
	"开启后把 VPN 网卡桥接进指定的局域网接口，让 VPN 与局域网处于同一二层网络。<br>仅需要二层互通的场景才开启，一般保持关闭。")
bridge_enable.default = "0"

bridge = s:taboption("advanced", Value, "bridge", "桥接接口",
	"要桥接进的局域网接口名（如 br-lan）。")
bridge.placeholder = "br-lan"
bridge:depends("bridge_enabled", "1")

routes = s:taboption("advanced", DynamicList, "routes", "静态路由",
	"手动配置静态路由，每行一个，格式：网段:下一跳<br>例如：192.168.2.0/24:10.9.0.2<br>启动后自动用 ip route 装进内核路由表，用于访问对端背后的网段。")
routes.placeholder = "192.168.2.0/24:10.9.0.2"
routes.datatype = "string"

return m
