# luci-app-tinc

LuCI web interface to control the tinc mesh VPN daemon on OpenWrt.

## Features

- **Overview page**: service state, peer list (name / address / port /
  distance / rx / tx / online), and advertised subnet list, parsed live from
  `tinc dump nodes` and `tinc dump subnets`.
- **Start / Stop** buttons wired to `/etc/init.d/tinc`.
- **Config page**: UCI settings (netname, config dir, single-file config path,
  enable) plus an in-browser editor for the single-file `config.toml`.

## Layout

```
luci-app-tinc/
├── Makefile                          # OpenWrt package definition
├── root/
│   └── etc/
│       ├── config/tinc               # UCI defaults
│       └── init.d/tinc               # procd init script
└── luasrc/
    ├── controller/tinc.lua           # routes + tinc dump parsing
    └── view/tinc/
        ├── overview.htm              # status page
        └── config.htm                # settings + config.toml editor
```

## Dependencies

- `tinc` (provides `/usr/bin/tinc` and `/usr/bin/tincd`)
- `luci-base`

## UCI config

```
config tinc 'main'
    option enabled '0'
    option netname 'vpn'
    option confdir '/etc/tinc/vpn'
    option config_file '/etc/tinc/config.toml'
```

- `confdir` is where `tinc.conf`, host files and keys live (the `-c`
  directory).
- `config_file` is the optional single-file `config.toml`; on first start the
  init script materialises it with `tinc up --config ... --no-start`.

## Install (from an OpenWrt SDK)

```sh
# copy the luci-app-tinc directory into package/
# then:
make menuconfig    # LuCI -> Applications -> luci-app-tinc
make package/luci-app-tinc/compile
```

## Manual install (without building an ipk)

```sh
mkdir -p /usr/lib/lua/luci/controller /usr/lib/lua/luci/view/tinc
cp luasrc/controller/tinc.lua /usr/lib/lua/luci/controller/
cp luasrc/view/tinc/*.htm /usr/lib/lua/luci/view/tinc/
cp root/etc/init.d/tinc /etc/init.d/tinc
cp root/etc/config/tinc /etc/config/tinc
chmod +x /etc/init.d/tinc
/etc/init.d/tinc enable
```
