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
		alias("admin", "services", "tinc", "overview"), _("tinc VPN"), 40).dependent = true

	entry({"admin", "services", "tinc", "overview"},
		template("tinc/overview"), _("Overview"), 10).leaf = true

	entry({"admin", "services", "tinc", "config"},
		template("tinc/config"), _("Config"), 20).leaf = true

	entry({"admin", "services", "tinc", "start"}, call("action_start")).leaf = true
	entry({"admin", "services", "tinc", "stop"},  call("action_stop")).leaf = true
	entry({"admin", "services", "tinc", "status"}, call("action_status")).leaf = true
	entry({"admin", "services", "tinc", "save"},   call("action_save")).leaf = true
end

-- Read UCI settings with defaults.
function settings()
	return {
		netname     = UCI:get("luci_tinc", "main", "netname")     or "vpn",
		confdir     = UCI:get("luci_tinc", "main", "confdir")     or "/etc/tinc/vpn",
		config_file = UCI:get("luci_tinc", "main", "config_file") or "/etc/tinc/config.toml",
		enabled     = UCI:get("luci_tinc", "main", "enabled")     or "0",
	}
end

function action_status()
	luci.http.prepare_content("application/json")
	luci.http.write_json({ running = is_running() })
end

function action_start()
	local s = settings()

	-- First run: materialize the single-file config if it exists.
	if not nixio.fs.stat(s.confdir) and s.config_file and nixio.fs.stat(s.config_file) then
		util.exec("/usr/sbin/tinc -c '" .. s.confdir .. "' -n " .. s.netname ..
			" up --config '" .. s.config_file .. "' --no-start")
	end

	if not nixio.fs.stat(s.confdir) then
		luci.template.render("tinc/overview", {
			error = "config directory does not exist: " .. s.confdir
		})
		return
	end

	sys.call("/etc/init.d/tinc start")
	luci.http.redirect(luci.dispatcher.build_url("admin/services/tinc/overview"))
end

function action_stop()
	sys.call("/etc/init.d/tinc stop")
	luci.http.redirect(luci.dispatcher.build_url("admin/services/tinc/overview"))
end

function action_save()
	local s = settings()

	UCI:set("luci_tinc", "main", "netname",     luci.http.formvalue("netname") or s.netname)
	UCI:set("luci_tinc", "main", "confdir",     luci.http.formvalue("confdir") or s.confdir)
	UCI:set("luci_tinc", "main", "config_file", luci.http.formvalue("config_file") or s.config_file)
	UCI:set("luci_tinc", "main", "enabled",     luci.http.formvalue("enabled") or "0")
	UCI:commit("luci_tinc")

	-- Also write the single-file config body when provided.
	local body = luci.http.formvalue("config_body")
	if body and s.config_file then
		local f = io.open(s.config_file, "w")
		if f then
			f:write(body)
			f:close()
		end
	end

	luci.http.redirect(luci.dispatcher.build_url("admin/services/tinc/config"))
end

-- True when a tincd process is running.
function is_running()
	return sys.call("pidof tincd >/dev/null 2>&1") == 0
end

-- Parse `tinc dump nodes` output.
--   A id 21b4... at MYSELF port 65535 ... status 0058 ... distance 0 ... rx 34 7385 tx 41 9019
function nodes()
	local s = settings()
	local out = {}
	local text = util.exec("/usr/sbin/tinc -c '" .. s.confdir .. "' dump nodes")
	if not text or text == "" then
		return out
	end

	for line in text:gmatch("[^\n]+") do
		local name    = line:match("^(%S+)")
		local id      = line:match("id (%S+)")
		local address = line:match("at (%S+)")
		local port    = line:match("port (%S+)")
		local status  = line:match("status (%S+)")
		local dist    = line:match("distance (%S+)")
		local rx      = line:match("rx (%S+) (%S+)")
		local tx      = line:match("tx (%S+) (%S+)")
		local self    = address == "MYSELF"

		if name then
			out[#out + 1] = {
				name    = name,
				id      = id or "",
				address = self and "MYSELF" or (address or "unknown"),
				port    = port or "unknown",
				status  = status or "0000",
				distance= tonumber(dist) or -1,
				rx      = rx or "0",
				tx      = tx or "0",
				myself  = self,
				online  = self or (tonumber(dist) or -1) >= 0,
			}
		end
	end

	table.sort(out, function(a, b) return a.name < b.name end)
	return out
end

-- Parse `tinc dump subnets` output: "1.1.1.1 owner A"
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

-- Read the single-file config for the editor.
function config_body()
	local s = settings()
	local f = io.open(s.config_file, "r")
	if not f then
		return ""
	end

	local body = f:read("*a")
	f:close()
	return body
end
