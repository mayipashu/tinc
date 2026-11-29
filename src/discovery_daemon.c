/*
    discovery_daemon.c -- daemon side of peer discovery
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

/*
 * Materialising discovery results, publishing our own record and the periodic
 * refresh timer.  This half needs tincd's state (nodes, ports, event loop) and
 * therefore lives outside libcommon, which is shared with the tinc tool.
 */

#include "system.h"

#include "address_cache.h"
#include "conf.h"
#include "discovery.h"
#include "ecdsa.h"
#include "event.h"
#include "fs.h"
#include "http.h"
#include "logger.h"
#include "names.h"
#include "net.h"
#include "netutl.h"
#include "node.h"
#include "subnet.h"
#include "utils.h"
#include "xalloc.h"

static bool materializing;
static timeout_t discovery_timer;
static bool timer_running;

int discovery_poll(bool force) {
	discovery_init();

	if(!discovery_enabled) {
		return 0;
	}

	int updated = 0;

	for list_each(discovery_source_t, s, &discovery_sources) {
		if(!force && s->next_poll > now.tv_sec) {
			continue;
		}

		if(discovery_refresh(s)) {
			updated++;
			s->next_poll = now.tv_sec + discovery_interval;
		} else {
			/* Exponential backoff, capped at one hour. */
			if(s->failures < 20) {
				s->failures++;
			}

			int shift = s->failures > 6 ? 6 : s->failures;
			int delay = discovery_interval << shift;

			if(delay > 3600 || delay <= 0) {
				delay = 3600;
			}

			if(delay < 10) {
				delay = 10;
			}

			s->next_poll = now.tv_sec + delay;
		}
	}

	if(updated) {
		discovery_materialize();
	}

	return updated;
}

static char *read_plain_file(const char *fname) {
	FILE *fp = fopen(fname, "r");

	if(!fp) {
		return NULL;
	}

	strbuf_t buf = {0};
	char chunk[4096];
	size_t r;

	while((r = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
		strbuf_add(&buf, chunk, r);
	}

	fclose(fp);

	if(!buf.data) {
		return xstrdup("");
	}

	return buf.data;
}

static char *read_host_file(const char *name) {
	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, name);
	return read_plain_file(fname);
}

/*
  Write the discovery results to hosts/<name> so that the rest of tinc (which
  only knows about configuration files) can use them.  Only the Address lines
  owned by discovery are rewritten; everything else in the file is preserved.
*/
static bool write_host_file(const char *name, const discovery_entry_t *e) {
	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, name);

	char *existing = read_plain_file(fname);
	strbuf_t kept = {0};

	if(existing) {
		char *copy = xstrdup(existing);
		char *saveptr = NULL;

		for(char *line = strtok_r(copy, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
			/*
			  Drop only the lines that discovery manages.  The Ed25519 key is
			  *not* one of them: it is the peer's identity, and the address
			  changed many times while the key stays the same.  Dropping it
			  would make the next connection fail authentication.
			*/
			if(!strncmp(line, "# tinc-discovery:", 17)) {
				continue;
			}

			if(!strncmp(line, "Address ", 8) || !strcmp(line, "Address")) {
				continue;
			}

			strbuf_addstr(&kept, line);
			strbuf_add(&kept, "\n", 1);
		}

		free(copy);
		free(existing);
	}

	char *address = NULL;
	char *port = NULL;
	sockaddr2str(&e->address, &address, &port);

	strbuf_t body = {0};

	if(kept.data) {
		strbuf_addstr(&body, kept.data);
	}

	strbuf_addstr(&body, "# tinc-discovery: managed block, do not edit below this line by hand\n");
	strbuf_addstr(&body, "Address = ");
	strbuf_addstr(&body, address);
	strbuf_addstr(&body, " ");
	strbuf_addstr(&body, port);
	strbuf_add(&body, "\n", 1);

	if(e->pubkey) {
		strbuf_addstr(&body, "Ed25519PublicKey = ");
		strbuf_addstr(&body, e->pubkey);
		strbuf_add(&body, "\n", 1);
	}

	if(e->subnets) {
		/* e->subnets already holds complete "Subnet = ..." values, one per
		 * line, so each of them needs the keyword. */
		char *copy = xstrdup(e->subnets);
		char *saveptr = NULL;

		for(char *line = strtok_r(copy, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
			if(!*line) {
				continue;
			}

			strbuf_addstr(&body, "Subnet = ");
			strbuf_addstr(&body, line);
			strbuf_add(&body, "\n", 1);
		}

		free(copy);
	}

	/* Atomic replace, so a running tincd never reads a half written file. */
	char tmpname[PATH_MAX + 8];
	snprintf(tmpname, sizeof(tmpname), "%s.tmp", fname);

	bool ok = false;
	FILE *fp = fopenmask(tmpname, "w", 0600);

	if(fp) {
		ok = fwrite(body.data, 1, body.len, fp) == body.len;
		ok = (fclose(fp) == 0) && ok;
		ok = ok && rename(tmpname, fname) == 0;

		if(!ok) {
			unlink(tmpname);
		}
	}

	if(!ok) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Discovery: could not write %s: %s", fname, strerror(errno));
	}

	free(address);
	free(port);
	strbuf_free(&kept);
	strbuf_free(&body);

	return ok;
}

void discovery_materialize(void) {
	discovery_init();

	if(materializing || !discovery_enabled) {
		return;
	}

	materializing = true;

	if(makedirs(DIR_HOSTS | DIR_CACHE)) {
		for list_each(discovery_source_t, s, &discovery_sources) {
			for list_each(discovery_entry_t, e, &s->entries) {
				if(!e->name || !e->has_address) {
					continue;
				}

				if(myself && !strcmp(e->name, myself->name)) {
					continue;
				}

				if(!write_host_file(e->name, e)) {
					continue;
				}

				node_t *n = lookup_node(e->name);

				/*
				  A peer found only through discovery does not exist in the
				  node tree yet: load_all_nodes() ran before we fetched the
				  records.  Create it so that autoconnection can dial it.
				*/
				if(!n) {
					n = new_node(e->name);
					node_add(n);
				}

				n->status.has_address = true;

				/* The address cache was built from the old host file, so it
				 * has to be re-read. */
				if(n->address_cache) {
					reset_address_cache(n->address_cache);
				}
			}
		}
	}

	materializing = false;
}

char *discovery_build_record(void) {
	char *address = NULL;
	char *port = NULL;

	/* Use the configured Address if there is one, for peers behind a NAT. */
	char *configured = NULL;

	if(lookup_config(&config_tree, "Address") && get_config_string(lookup_config(&config_tree, "Address"), &configured) && configured) {
		char *sep = strchr(configured, ' ');
		char *colon = strchr(configured, ':');

		if(colon && (!sep || colon < sep)) {
			sep = colon;
		}

		if(sep) {
			*sep++ = 0;
			sep += strspn(sep, " ");
			port = xstrdup(sep);
		}

		address = xstrdup(configured);
		free(configured);
	}

	if(!address || !*address) {
		free(address);
		char hostname[256] = "";

		if(gethostname(hostname, sizeof(hostname))) {
			snprintf(hostname, sizeof(hostname), "%s", "localhost");
		}

		hostname[sizeof(hostname) - 1] = 0;
		address = xstrdup(hostname);
	}

	if(!port || !*port) {
		free(port);
		port = xstrdup(myport.tcp ? myport.tcp : "655");
	}

	char *pubkey = NULL;

	if(myself && myself->connection && ecdsa_active(myself->connection->ecdsa)) {
		pubkey = ecdsa_get_base64_public_key(myself->connection->ecdsa);
	}

	/* Include Subnet lines from our own host config file. */
	char *hostfile = myself ? read_host_file(myself->name) : NULL;
	strbuf_t subnets = {0};

	if(hostfile) {
		char *copy = xstrdup(hostfile);
		char *saveptr = NULL;

		for(char *line = strtok_r(copy, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
			if(!strncasecmp(line, "Subnet", 6) && strchr("\t =", line[6])) {
				strbuf_addstr(&subnets, line);
				strbuf_add(&subnets, "\n", 1);
			}
		}

		free(copy);
		free(hostfile);
	}

	strbuf_t record = {0};
	strbuf_addstr(&record, "Name = ");
	strbuf_addstr(&record, myself ? myself->name : (myname ? myname : "tinc"));
	strbuf_add(&record, "\n", 1);
	strbuf_addstr(&record, "Address = ");
	strbuf_addstr(&record, address);
	strbuf_addstr(&record, " ");
	strbuf_addstr(&record, port);
	strbuf_add(&record, "\n", 1);

	if(subnets.data) {
		strbuf_addstr(&record, subnets.data);
	}

	if(pubkey) {
		strbuf_addstr(&record, "Ed25519PublicKey = ");
		strbuf_addstr(&record, pubkey);
		strbuf_add(&record, "\n", 1);
	}

	free(address);
	free(port);
	free(pubkey);
	strbuf_free(&subnets);

	return record.data ? record.data : xstrdup("");
}

static void discovery_timer_handler(void *data) {
	(void)data;

	if(!discovery_enabled) {
		return;
	}

	if(discovery_poll(false)) {
		/* Let tincd retry immediately instead of waiting for the next
		 * reconnect backoff to expire. */
		retry();
	}

	timeout_set(&discovery_timer, &(struct timeval) {
		discovery_interval, jitter()
	});
}

void discovery_start_timer(void) {
	discovery_init();

	if(timer_running || !discovery_enabled) {
		return;
	}

	timer_running = true;
	timeout_add(&discovery_timer, discovery_timer_handler, NULL, &(struct timeval) {
		discovery_interval, jitter()
	});
}

void discovery_stop_timer(void) {
	if(!timer_running) {
		return;
	}

	timer_running = false;
	timeout_del(&discovery_timer);
}
