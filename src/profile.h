#ifndef TINC_PROFILE_H
#define TINC_PROFILE_H

/*
    profile.h -- declarative, file based node setup (like EasyTier's config)
    Copyright (C) 2026 tinc-one contributors

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include "system.h"
#include "list.h"

/*
 * A profile is a single INI-like file that describes a whole node, so that
 * `tinc up --config FILE` can set everything up without a swarm of flags.
 * It deliberately looks like EasyTier's TOML configuration in structure (flat
 * key/value pairs in sections) while staying trivial to parse without pulling
 * in a TOML library.
 *
 *   [node]
 *   Name    = pi
 *   Address = 10.42.0.2/24        ; address on the tap interface
 *   MTU     = 1500
 *
 *   [interface]
 *   Type   = tap
 *   Name   = tinc
 *   Bridge = br-lan
 *   MAC    = 02:00:00:00:00:02
 *
 *   [network]
 *   Mode        = switch
 *   ListenPort  = 655
 *   PublicAddress = vpn.example.com:655
 *   Secret        = shared password used to authenticate peers
 *
 *   [discovery]
 *   URL         = txt://vpn.example.com
 *   URL         = https://vpn.example.com/nodes
 *   Interval    = 300
 *   TLSVerify   = yes
 *
 *   [peer]
 *   Address = 203.0.113.10:655
 *   Key     = <base64>
 *   Name    = alice
 *
 * Values are read with the same "key = value" splitting tinc already uses for
 * its own configuration files, so comments, quoting and blank lines behave the
 * same way.
 */

typedef struct profile_peer_t {
	char *name;
	char *address;
	char *port;
	char *key;
	char *subnets;          /* newline separated */
} profile_peer_t;

typedef struct profile_t {
	/* [node] */
	char *name;
	char *address;          /* address/prefix assigned to the interface */
	char *mac;
	char *subnets;          /* extra "Subnet = ..." values, newline separated */
	int mtu;
	char *user;             /* run tincd as this user (drop privileges) */

	/* [interface] */
	char *type;             /* tap (default), tun, ... */
	char *iface;
	char *bridge;

	/* [network] */
	char *mode;
	char *port;
	char *public_address;
	char *secret;
	bool advertise_routes;
	bool set_advertise_routes;
	char *advertise_interface;
	int advertise_interval;
	bool autoconnect;
	bool set_autoconnect;
	bool tcponly;
	bool set_tcponly;
	bool route_subnets;
	bool set_route_subnets;

	/* [discovery] */
	list_t urls;
	int interval;
	bool tls_verify;
	bool set_tls_verify;

	/* [peer] sections */
	list_t peers;
} profile_t;

extern void profile_free(profile_t *profile);

/*
  Load a profile.  Returns NULL and sets *err on failure; on success the caller
  owns the returned profile and must free it with profile_free().
*/
extern profile_t *profile_load(const char *filename, char **err) ATTR_MALLOC;

/* Implements `tinc up --config FILE [--start/--no-start]`. */
extern int profile_up(const char *filename, bool start, bool force);

#endif // TINC_PROFILE_H
