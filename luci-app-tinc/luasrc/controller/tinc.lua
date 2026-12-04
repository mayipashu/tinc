--[[
LuCI controller for tinc VPN
Copyright (C) 2026 tinc-one contributors
Licensed under GPL-2.0
]]--

module("luci.controller.tinc", package.seeall)

local util  = require "luci.util"
local sys   = require "luci.sys"
local uci   = require "luci.model.uci"
local nixio = require "nixio"

local UCI = uci.cursor()

function index()
	entry({"admin", "services", "tinc"},
		alias("admin", "services", "tinc", "overview"), _("tinc 组网"), 40).dependent = true

	entry({"admin", "services", "tinc", "overview"},
		template("tinc/overview"), _("状态总览"), 10).leaf = true

	entry({"admin", "services", "tinc", "config"},
		cbi("tinc"), _("配置"), 20).leaf = true

	entry({"admin", "services", "tinc", "start"}, call("action_start")).leaf = true
	entry({"admin", "services", "tinc", "stop"},  call("action_stop")).leaf = true
end

-- UCI 元信息
function settings()
	return {
		netname     = UCI:get("luci_tinc", "main", "netname")     or "vpn",
		confdir     = UCI:get("luci_tinc", "main", "confdir")     or "/etc/tinc/vpn",
		config_file = UCI:get("luci_tinc", "main", "config_file") or "/etc/tinc/config.toml",
		enabled     = UCI:get("luci_tinc", "main", "enabled")     or "0",
	}
end

function action_start()
	local s = settings()

	-- 首次启动：如果配置目录不存在且有单文件配置，先用 tinc up 物化配置
	if not nixio.fs.stat(s.confdir) and s.config_file and nixio.fs.stat(s.config_file) then
		util.exec("/usr/sbin/tinc -c '" .. s.confdir .. "' -n " .. s.netname ..
			" up --config '" .. s.config_file .. "' --no-start")
	end

	if not nixio.fs.stat(s.confdir) then
		luci.template.render("tinc/overview", {
			errmsg = "配置目录不存在: " .. s.confdir .. "，请先在「配置」页填写并保存，或提供单文件配置。"
		})
		return
	end

	sys.call("/etc/init.d/luci_tinc start")
	luci.http.redirect(luci.dispatcher.build_url("admin/services/tinc/overview"))
end

function action_stop()
	sys.call("/etc/init.d/luci_tinc stop")
	luci.http.redirect(luci.dispatcher.build_url("admin/services/tinc/overview"))
end

function is_running()
	return sys.call("pidof tincd >/dev/null 2>&1") == 0
end

-- 解析 `tinc dump nodes`
function nodes()
	local s = settings()
	local out = {}
	local text = util.exec("/usr/sbin/tinc -c '" .. s.confdir .. "' dump nodes")

	if not text or text == "" then
		return out
	end

	for line in text:gmatch("[^\n]+") do
		local name    = line:match("^(%S+)")
		local address = line:match("at (%S+)")
		local port    = line:match("port (%S+)")
		local dist    = line:match("distance (%S+)")
		local rx      = line:match("rx (%S+) (%S+)")
		local tx      = line:match("tx (%S+) (%S+)")
		local self    = address == "MYSELF"

		if name then
			out[#out + 1] = {
				name = name,
				address = self and "本机" or (address or "未知"),
				port = port or "-",
				distance = tonumber(dist) or -1,
				rx = rx or "0",
				tx = tx or "0",
				myself = self,
				online = self or (tonumber(dist) or -1) >= 0,
			}
		end
	end

	table.sort(out, function(a, b) return a.name < b.name end)
	return out
end

-- 解析 `tinc dump subnets`
function subnets()
	local s = settings()
	local out = {}
	local text = util.exec("/usr/sbin/tinc -c '" .. s.confdir .. "' dump subnets")

	if not text or text == "" then
		return out
	end

	for line in text:gmatch("[^\n]+") do
		local net   = line:match("^(%S+)")
		local owner = line:match("owner (%S+)")

		if net and owner then
			out[#out + 1] = { net = net, owner = owner }
		end
	end

	table.sort(out, function(a, b)
		if a.owner == b.owner then return a.net < b.net end
		return a.owner < b.owner
	end)
	return out
end
