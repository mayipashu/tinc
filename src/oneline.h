#ifndef TINC_ONELINE_H
#define TINC_ONELINE_H

/*
    oneline.h -- `tinc up`, a single command that brings a node online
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
    51 Franklin Street, Fifth Floor, Boston, MA 02111-1307 USA.
*/

#include "system.h"

/*
  Options shared by `tinc up` (command line) and `tinc up --config FILE`
  (declarative profile).  Kept in the header so profile.c can build one.
*/
typedef struct up_options_t {
	const char *name;
	const char *ipv4;               /* "10.42.0.2" */
	const char *prefix;             /* "24" */
	const char *iface;              /* tap interface name */
	const char *bridge;             /* bridge to add the tap to */
	const char *mac;                /* MAC address for the tap */
	const char *address;            /* our externally reachable address */
	const char *mode;               /* "switch" (default), "hub" or "router" */
	const char *subnets;            /* extra "Subnet = ..." values, newline separated */
	char **discovery;
	int discovery_count;
	int mtu;
	bool start;
	bool force;
	bool print_record;
	const char *profile;            /* --config FILE */
	const char *secret;             /* --secret PASS, shared network password */
	bool advertise_routes;          /* announce our own interface prefixes */
	const char *advertise_interface;/* comma separated interface filter */
	int advertise_interval;         /* rescan period, 0 for the default */
	bool tcponly;                   /* carry data over the meta (TCP) link */
	bool route_subnets;             /* install kernel routes for learned subnets */
	const char *user;               /* run tincd as this user (drop privileges) */
} up_options_t;

/* Steps, exposed so profile.c can reuse them. */
extern bool oneline_write_config(const up_options_t *opts, const char *port,
                                 int discovery_interval, bool tls_verify, bool set_tls_verify);
extern bool oneline_ensure_keys(const char *name);
extern bool oneline_write_subnets(const up_options_t *opts);
extern bool oneline_write_scripts(const up_options_t *opts);
extern int oneline_start_daemon(const up_options_t *opts, const char *port, bool force);

/* Implements `tinc up [options] DISCOVERY-URL...`. */
extern int cmd_up(int argc, char *argv[]);

/* Implements `tinc down`, which stops the daemon and removes the interface. */
extern int cmd_down(int argc, char *argv[]);

/* Implements `tinc record`, which prints our own discovery record. */
extern int cmd_record(int argc, char *argv[]);

#endif // TINC_ONELINE_H
