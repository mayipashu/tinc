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
#include "asyncjob.h"
#include "discovery.h"
#include "dnstxt.h"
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


/*
  Fetching a source blocks: it is a DNS query or a TLS handshake.  Both run on
  a worker thread, and the result is parsed and published here on the event
  loop, where hosts/ files and the outgoing connection list may be touched.
*/
typedef struct discovery_fetch_t {
	discovery_source_t *source;
	bool is_http;
	char *url;              /* copy: the worker never reads s->url */
	char *etag;             /* snapshot for a conditional request */
	char *last_modified;

	/* Results, filled in by the worker. */
	char *blob;
	char *name_hint;
	char *err;
	char *new_etag;
	char *new_last_modified;
	int status;             /* HTTP status code, 0 for non-HTTP sources */
	bool transport_ok;      /* the request itself completed */
} discovery_fetch_t;

static void discovery_fetch_free(discovery_fetch_t *f) {
	free(f->url);
	free(f->etag);
	free(f->last_modified);
	free(f->blob);
	free(f->name_hint);
	free(f->err);
	free(f->new_etag);
	free(f->new_last_modified);
	free(f);
}

/* Runs on the worker thread. */
static void *discovery_fetch_work(void *arg) {
	discovery_fetch_t *f = arg;

	if(f->is_http) {
		http_response_t response;

		if(!http_get(f->url, f->etag, f->last_modified, &response, &f->err)) {
			return NULL;
		}

		f->transport_ok = true;
		f->status = response.status;

		if(response.status == 200) {
			f->blob = response.body ? response.body : xstrdup("");
			response.body = NULL;
			f->new_etag = response.etag;
			response.etag = NULL;
			f->new_last_modified = response.last_modified;
			response.last_modified = NULL;
		}

		http_response_free(&response);
	} else {
		f->blob = discovery_fetch_url(f->url, &f->name_hint, &f->err);
		f->transport_ok = f->blob != NULL;
	}

	return NULL;
}

static void discovery_refresh_failed(discovery_source_t *s) {
	if(s->failures < 20) {
		s->failures++;
	}

	/* Exponential backoff, capped at one hour. */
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

/* Runs on the event loop. */
static void discovery_fetch_done(void *arg) {
	discovery_fetch_t *f = arg;
	discovery_source_t *s = f->source;

	s->fetching = false;

	if(!f->transport_ok) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Discovery %s: %s", s->url, f->err ? f->err : "unknown error");
		discovery_refresh_failed(s);
		discovery_fetch_free(f);
		return;
	}

	if(f->is_http && f->status == 304) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Discovery %s: not modified", s->url);
		s->last_update = now.tv_sec;
		s->failures = 0;
		s->next_poll = now.tv_sec + discovery_interval;
		discovery_fetch_free(f);
		return;
	}

	if(f->is_http && f->status != 200) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Discovery %s: HTTP status %d", s->url, f->status);
		discovery_refresh_failed(s);
		discovery_fetch_free(f);
		return;
	}

	list_t entries;
	list_setup(&entries, discovery_entry_free);
	discovery_parse_blob(f->blob ? f->blob : "", s->name ? s->name : f->name_hint, &entries);

	int count = 0;

	for list_each(discovery_entry_t, e, &entries) {
		if(e->name && check_id(e->name) && e->has_address) {
			count++;
		}
	}

	if(!count) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Discovery %s: no usable peers found", s->url);
		list_empty_list(&entries);
		discovery_refresh_failed(s);
		discovery_fetch_free(f);
		return;
	}

	list_empty_list(&s->entries);
	s->entries = entries;
	s->last_update = now.tv_sec;
	s->failures = 0;
	s->next_poll = now.tv_sec + discovery_interval;

	if(f->new_etag) {
		free(s->etag);
		s->etag = f->new_etag;
		f->new_etag = NULL;
	}

	if(f->new_last_modified) {
		free(s->last_modified);
		s->last_modified = f->new_last_modified;
		f->new_last_modified = NULL;
	}

	logger(DEBUG_CONNECTIONS, LOG_INFO, "Discovery %s: %d peer(s)", s->url, count);

	discovery_materialize();

	/* Let tincd retry immediately instead of waiting for the next reconnect
	 * backoff to expire. */
	retry();

	discovery_fetch_free(f);
}

bool discovery_refresh_async(discovery_source_t *s) {
	if(!s || s->fetching) {
		return false;
	}

	discovery_fetch_t *f = xzalloc(sizeof(*f));
	f->source = s;
	f->url = xstrdup(s->url);
	f->is_http = !strncasecmp(s->url, "http://", 7) || !strncasecmp(s->url, "https://", 8);

	if(f->is_http) {
		if(s->etag) {
			f->etag = xstrdup(s->etag);
		}

		if(s->last_modified) {
			f->last_modified = xstrdup(s->last_modified);
		}
	} else {
		/* Build the resolver configuration here rather than on the worker:
		 * the server list is shared and only ever written once. */
		dnstxt_prime();
	}

	s->fetching = true;

	if(!async_run(discovery_fetch_work, discovery_fetch_done, f)) {
		/* No worker thread: async_run() already ran both callbacks inline. */
		return true;
	}

	return true;
}

/*
  Fetches run on worker threads, so this only starts them.  Their results land
  in discovery_update_hook() below, on the event loop, where it is safe to
  touch hosts/ files and ask tinc to retry its outgoing connections.
*/
int discovery_poll(bool force) {
	discovery_init();

	if(!discovery_enabled) {
		return 0;
	}

	int started = 0;

	for list_each(discovery_source_t, s, &discovery_sources) {
		if(!force && s->next_poll > now.tv_sec) {
			continue;
		}

		if(s->fetching) {
			continue;
		}

		if(discovery_refresh_async(s)) {
			started++;
		}
	}

	return started;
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

	/* Just schedules fetches; their completion triggers materialise + retry. */
	discovery_poll(false);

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
