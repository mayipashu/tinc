#ifndef TINC_DISCOVERY_H
#define TINC_DISCOVERY_H

/*
    discovery.h -- Zero-configuration peer discovery via DNS TXT records or HTTP(S)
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
#include "net.h"

/*
 * Discovery record syntax
 * -----------------------
 * A discovery source is a URL pointing at a "record blob".  The blob is a
 * newline separated list of "key = value" pairs, exactly like a tinc host
 * file.  Two forms are understood:
 *
 *   txt://domain[.name]        DNS TXT record of "domain" (or the A record of
 *                              "host.domain"), concatenated.
 *   txt://domain@name          Same, but name overrides the peered node name.
 *   http://host/path           Body of the HTTP(S) response.
 *   https://host/path
 *
 * Keys understood in a blob:
 *
 *   Name          = alice            (required)
 *   Address       = 1.2.3.4 655      (optional, "port" defaults to Port)
 *   Port          = 655              (optional, defaults to 655)
 *   Ed25519PublicKey = <base64>      (optional, enables authentication)
 *   Endpoint      = host:port        (optional, alias for Address)
 *   Subnet        = 10.0.0.1/32      (optional, advertised subnet)
 *
 * A plain "host:port" or "ip port" body (one per line) is also accepted, which
 * makes simple HTTP endpoints and shell-scripted TXT records usable without
 * changing their format.
 */

typedef struct discovery_entry_t {
	char *name;             /* node name */
	sockaddr_t address;     /* resolved peer address */
	bool has_address;
	char *pubkey;           /* base64 Ed25519 public key, or NULL */
	char *subnets;          /* newline separated list of Subnet statements, or NULL */
} discovery_entry_t;

typedef struct discovery_source_t {
	char *url;              /* as configured */
	char *name;             /* node name hint from txt://domain@name, or NULL */
	list_t entries;         /* list of discovery_entry_t */
	time_t last_update;     /* last successful fetch */
	char *etag;             /* HTTP ETag, used for conditional requests */
	char *last_modified;    /* HTTP Last-Modified, ditto */
	time_t next_poll;       /* earliest time of the next attempt */
	int failures;           /* consecutive failures, used for backoff */
	bool fetching;          /* an async fetch is in flight */
	timeout_t ev;
} discovery_source_t;

#include "http.h"

/* Shared internals between discovery.c and discovery_daemon.c. */
typedef struct strbuf_t {
	char *data;
	size_t len;
	size_t size;
} strbuf_t;

extern void strbuf_add(strbuf_t *buf, const char *data, size_t len);
extern void strbuf_addstr(strbuf_t *buf, const char *str);
extern void strbuf_free(strbuf_t *buf);
extern void list_setup(list_t *list, list_action_t del);
extern void discovery_entry_free(const void *data);
extern void discovery_entry_add_subnet(discovery_entry_t *e, const char *subnet);
extern void discovery_parse_blob(const char *blob, const char *name_hint, list_t *entries);
/* Start an asynchronous refresh of one source (implemented by the daemon, which
 * is the only consumer). Returns false when nothing was started. */
extern bool discovery_refresh_async(discovery_source_t *s);
extern void discovery_init(void);

extern list_t discovery_sources;
extern bool discovery_enabled;
extern int discovery_interval;

extern bool discovery_add(const char *url, char **err);
extern void discovery_free_all(void);

/* Start a refresh for every source that is due. Returns the number started;
 * results arrive later through the update hook. */
extern int discovery_poll(bool force);

/* Look up the peer record for a node name in the already fetched results. */
extern discovery_entry_t *discovery_lookup(const char *name);

/* Write/refresh hosts/<name> files and the discovery cache from fetched data. */
extern void discovery_materialize(void);

/* Build the record blob describing this node, including its public key. */
extern char *discovery_build_record(void) ATTR_MALLOC;

/* Start/stop the periodic refresh timer inside tincd. */
extern void discovery_start_timer(void);
extern void discovery_stop_timer(void);

/* Low level helpers, also useful for `tinc up --publish`. */

/* Follow a discovery URL and return the record blob it refers to. */
extern char *discovery_fetch_url(const char *url, char **name_hint, char **err) ATTR_MALLOC;

#endif // TINC_DISCOVERY_H
