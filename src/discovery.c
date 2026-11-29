/*
    discovery.c -- Zero-configuration peer discovery via DNS TXT records or HTTP(S)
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
 * This is the tinc equivalent of EasyTier's "manual peer discovery with TXT
 * and HTTP endpoints".  Instead of making every node configure an Address for
 * every peer, a node can point tinc at one or more "discovery URLs":
 *
 *     Discovery = txt://vpn.example.com
 *     Discovery = https://vpn.example.com/nodes
 *
 * Each URL resolves to a small text document listing the nodes of the VPN
 * (format documented in discovery.h).  tincd polls those URLs, writes the
 * result into hosts/<name> (exactly like `tinc add Address` would) and then
 * lets its normal autoconnection logic dial the peers.  Because the documents
 * are plain tinc host files, Ed25519 public keys travel with the addresses,
 * which means the usual tinc authentication still applies - unlike EasyTier's
 * discovery, an attacker who can spoof the record cannot impersonate a node.
 */

#include "system.h"

#include "address_cache.h"
#include "conf.h"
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

list_t discovery_sources;
bool discovery_enabled = false;

int discovery_interval = 300;           /* seconds between refreshes */
static bool discovery_ready;

/* Make sure discovery_sources is usable before anyone touches it. */
void discovery_init(void) {
	if(discovery_ready) {
		return;
	}

	discovery_ready = true;
	memset(&discovery_sources, 0, sizeof(discovery_sources));
}

void list_setup(list_t *list, list_action_t del) {
	memset(list, 0, sizeof(*list));
	list->delete = del;
}

void discovery_entry_free(const void *data) {
	const discovery_entry_t *e = data;
	free(e->name);
	free(e->pubkey);
	free(e->subnets);
	sockaddrfree((sockaddr_t *)&e->address);
}

/*
  A growable string buffer; the discovery code does a lot of concatenation.
*/
void strbuf_add(strbuf_t *buf, const char *data, size_t len) {
	if(buf->len + len + 1 > buf->size) {
		size_t size = buf->size ? buf->size : 256;

		while(size < buf->len + len + 1) {
			size *= 2;
		}

		buf->data = xrealloc(buf->data, size);
		buf->size = size;
	}

	memcpy(buf->data + buf->len, data, len);
	buf->len += len;
	buf->data[buf->len] = 0;
}

void strbuf_addstr(strbuf_t *buf, const char *str) {
	strbuf_add(buf, str, strlen(str));
}

void strbuf_free(strbuf_t *buf) {
	free(buf->data);
	memset(buf, 0, sizeof(*buf));
}

void discovery_entry_add_subnet(discovery_entry_t *e, const char *subnet) {
	/* Validate the subnet so a broken record cannot confuse tinc later on. */
	subnet_t parsed = {0};

	if(!str2net(&parsed, subnet)) {
		return;
	}

	if(e->subnets) {
		char *needle = NULL;
		xasprintf(&needle, "%s\n", subnet);

		bool found = !strcmp(e->subnets, subnet) || strstr(e->subnets, needle);
		free(needle);

		if(found) {
			return;
		}

		char *joined = NULL;
		xasprintf(&joined, "%s\n%s", e->subnets, subnet);
		free(e->subnets);
		e->subnets = joined;
	} else {
		e->subnets = xstrdup(subnet);
	}
}

static void discovery_entry_set_address(discovery_entry_t *e, const char *address, const char *port) {
	free(e->address.unknown.address);
	free(e->address.unknown.port);
	memset(&e->address, 0, sizeof(e->address));

	e->address = str2sockaddr(address, port ? port : "655");
	e->has_address = e->address.sa.sa_family != AF_UNKNOWN;

	if(!e->has_address) {
		/* Keep the original strings so we can log them. */
	}
}

/*
  Merge entries that describe the same node.  This is what makes unordered DNS
  RRsets (and documents that mention a node twice) work: the first block wins,
  later blocks only fill in what is still missing.
*/
static void discovery_merge_entries(list_t *entries) {
	for(list_node_t *node = entries->head, *next; node; node = next) {
		next = node->next;
		discovery_entry_t *e = node->data;

		for(list_node_t *other = entries->head; other && other != node; other = other->next) {
			discovery_entry_t *prev = other->data;

			if(strcasecmp(prev->name, e->name)) {
				continue;
			}

			if(!prev->has_address && e->has_address) {
				prev->address = e->address;
				prev->has_address = true;
				memset(&e->address, 0, sizeof(e->address));
				e->has_address = false;
			}

			if(!prev->pubkey && e->pubkey) {
				prev->pubkey = e->pubkey;
				e->pubkey = NULL;
			}

			if(!prev->subnets && e->subnets) {
				prev->subnets = e->subnets;
				e->subnets = NULL;
			}

			list_delete_node(entries, node);
			break;
		}
	}
}

/*
  Apply one "key = value" line to an entry.  Returns false if the key is not one
  we accept from a discovery document.
*/
static bool discovery_apply(const char *key, const char *value, discovery_entry_t *e, const char *port_hint) {
	if(!strcasecmp(key, "Address") || !strcasecmp(key, "Endpoint")) {
		char *copy = xstrdup(value);
		char *port = strchr(copy, ':');
		char *space = strchr(copy, ' ');

		if(space && (!port || space < port)) {
			*space++ = 0;
			port = space;
		} else if(port) {
			*port++ = 0;
		}

		discovery_entry_set_address(e, copy, port ? port : (port_hint && *port_hint ? port_hint : "655"));
		free(copy);
		return true;
	}

	if(!strcasecmp(key, "Port")) {
		if(e->has_address) {
			discovery_entry_set_address(e, value, NULL);
		}

		return true;
	}

	if(!strcasecmp(key, "Ed25519PublicKey") || !strcasecmp(key, "PublicKey")) {
		free(e->pubkey);
		e->pubkey = xstrdup(value);
		return true;
	}

	if(!strcasecmp(key, "Subnet")) {
		discovery_entry_add_subnet(e, value);
		return true;
	}

	return false;
}

/*
  Parse a single "key = value" stanza (one DNS TXT record, or one blank-line
  separated stanza of an HTTP document) into entries.  A Name starts a new
  entry, so a stanza may describe several nodes.
*/
static void discovery_parse_stanza(char *stanza, const char *name_hint, list_t *entries) {
	/*
	  A DNS server may return the records of one node in any order, and many
	  publishers store one "key = value" per TXT record.  So: collect every
	  key first, and only build the entry once the Name is known.
	*/
	typedef struct kv_t {
		char *key;
		char *value;
	} kv_t;

	kv_t *kv = NULL;
	size_t count = 0, size = 0;
	char *name = name_hint ? xstrdup(name_hint) : NULL;

	char *saveptr = NULL;

	for(char *line = strtok_r(stanza, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
		while(*line == ' ' || *line == '\t' || *line == '\r') {
			line++;
		}

		size_t len = strlen(line);

		while(len && strchr(" \t\r\"", line[len - 1])) {
			line[--len] = 0;
		}

		/* Some TXT publishers keep the surrounding quotes. */
		if(*line == '"') {
			line++;
		}

		if(!*line || *line == '#') {
			continue;
		}

		size_t keylen = strcspn(line, "\t =");
		char *value = line + keylen;
		value += strspn(value, "\t ");
		line[keylen] = 0;

		if(*value == '=') {
			value++;
			value += strspn(value, "\t ");
		}

		if(!*value) {
			continue;
		}

		if(!strcasecmp(line, "Name")) {
			if(name) {
				/* A second Name means a second node: flush the first one. */
				discovery_entry_t *e = xzalloc(sizeof(*e));
				e->name = name;
				name = NULL;

				for(size_t i = 0; i < count; i++) {
					discovery_apply(kv[i].key, kv[i].value, e, NULL);
					free(kv[i].key);
					free(kv[i].value);
				}

				count = 0;

				if(e->has_address && check_id(e->name)) {
					list_insert_tail(entries, e);
				} else {
					discovery_entry_free(e);
					free(e);
				}
			}

			name = xstrdup(value);
			continue;
		}

		if(count == size) {
			size = size ? size * 2 : 8;
			kv = xrealloc(kv, size * sizeof(*kv));
		}

		kv[count].key = xstrdup(line);
		kv[count].value = xstrdup(value);
		count++;
	}

	if(name) {
		discovery_entry_t *e = xzalloc(sizeof(*e));
		e->name = name;

		for(size_t i = 0; i < count; i++) {
			discovery_apply(kv[i].key, kv[i].value, e, NULL);
			free(kv[i].key);
			free(kv[i].value);
		}

		if(e->has_address && check_id(e->name)) {
			list_insert_tail(entries, e);
		} else {
			discovery_entry_free(e);
			free(e);
		}
	} else {
		for(size_t i = 0; i < count; i++) {
			free(kv[i].key);
			free(kv[i].value);
		}
	}

	free(kv);
}

/*
  Parse a bare "host:port" / "host port" list, used when the document does not
  use the key = value syntax at all.
*/
static void discovery_parse_bare(char *doc, const char *name_hint, list_t *entries) {
	char *saveptr = NULL;

	for(char *line = strtok_r(doc, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
		while(*line == ' ' || *line == '\t' || *line == '\r' || *line == '"') {
			line++;
		}

		size_t len = strlen(line);

		while(len && strchr(" \t\r\"", line[len - 1])) {
			line[--len] = 0;
		}

		if(!*line || *line == '#') {
			continue;
		}

		char *port = NULL;
		char *host = xstrdup(line);
		char *colon = strrchr(host, ':');

		if(colon && !strchr(colon + 1, ':')) {
			*colon++ = 0;
			port = colon;
		} else {
			char *space = strchr(host, ' ');

			if(space) {
				*space++ = 0;
				port = space;
			}
		}

		if(!*host) {
			free(host);
			continue;
		}

		discovery_entry_t *e = xzalloc(sizeof(*e));

		/* A bare list has no explicit node name; derive a valid one from the
		 * host so that "10.0.0.9:7777" becomes node 10_0_0_9. */
		if(name_hint) {
			e->name = xstrdup(name_hint);
		} else {
			char *derived = xstrdup(host);

			for(char *c = derived; *c; c++) {
				if(!isalnum((uint8_t) *c) && *c != '_') {
					*c = '_';
				}
			}

			e->name = derived;
		}
		discovery_entry_set_address(e, host, port);

		if(e->name && check_id(e->name) && e->has_address) {
			list_insert_tail(entries, e);
		} else {
			discovery_entry_free(e);
			free(e);
		}

		free(host);
	}
}

/*
  Parse a discovery document.

  Three shapes are understood:

  1. one peer per DNS TXT record, where a record contains several
     "key = value" lines.  dnstxt_lookup() concatenates the character strings
     of one record and separates records with a blank line, so records become
     blank-line separated stanzas;
  2. a tinc host file, possibly with several peers separated by blank lines;
  3. a bare "host:port" list (for CGI scripts and shell generated records).

  Within one stanza a "Name = ..." always starts a new peer, so a document
  without blank lines still works when it repeats the Name key.
*/
void discovery_parse_blob(const char *blob, const char *name_hint, list_t *entries) {
	if(!blob || !*blob) {
		return;
	}

	char *copy = xstrdup(blob);

	/*
	  Normalise the separators found in the wild:

	  - CRLF line endings;
	  - a literal "\n" escape, which is how many DNS UIs (and dnsmasq passed
	    a "\n" in its config) let you store several keys in one TXT record;
	  - ";" between key/value pairs, the other common txt-record convention.
	*/
	char *out = copy;

	for(char *p = copy; *p;) {
		if(*p == '\r') {
			p++;
			continue;
		}

		if(p[0] == '\\' && p[1] == 'n') {
			*out++ = '\n';
			p += 2;
			continue;
		}

		if(*p == ';') {
			/* Only a separator when it is followed by something that looks
			 * like a key (a letter), never when it is inside a base64 blob or
			 * a URL. */
			char *q = p + 1;

			while(*q == ' ' || *q == '\t') {
				q++;
			}

			if(isalpha((uint8_t) *q) && strchr(q, '=')) {
				*out++ = '\n';
				p++;
				continue;
			}
		}

		*out++ = *p++;
	}

	*out = 0;

	/*
	  A bare "host:port" list has no keys at all, so treat it separately.
	*/
	if(!strchr(copy, '=')) {
		discovery_parse_bare(copy, name_hint, entries);
		free(copy);
		discovery_merge_entries(entries);
		return;
	}

	/*
	  Split the document into stanzas separated by blank lines.  dnstxt_lookup()
	  uses a blank line as the "different TXT record" marker; in an HTTP
	  document a blank line separates host file stanzas.  Each stanza is parsed
	  on its own, and a Name inside it starts another peer.

	  Grouping purely by the Name key would not be enough: DNS returns an RRset
	  in arbitrary order, so with one key per record there is no way to tell
	  which Subnet belongs to which node.  Each TXT record must therefore
	  describe one node completely (see doc/discovery.md).
	*/
	char *stanza = copy;

	for(char *p = copy; *p; p++) {
		if(*p != '\n') {
			continue;
		}

		/* Is the next line empty (or is this the end of the document)? */
		char *next = p + 1;

		while(*next == ' ' || *next == '\t') {
			next++;
		}

		bool boundary = (*next == '\n' || *next == 0);

		if(!boundary) {
			continue;
		}

		*p = 0;

		if(*stanza) {
			discovery_parse_stanza(stanza, name_hint, entries);
		}

		/* Skip the remaining blank lines of this separator. */
		p = next - 1;

		while(p[1] == '\n') {
			p++;
		}

		stanza = p + 1;
	}

	if(*stanza) {
		discovery_parse_stanza(stanza, name_hint, entries);
	}

	free(copy);
	discovery_merge_entries(entries);
}


bool discovery_add(const char *url, char **err) {
	discovery_init();

	if(err) {
		*err = NULL;
	}

	if(!url || !*url) {
		return false;
	}

	if(strncasecmp(url, "txt://", 6) && strncasecmp(url, "http://", 7) && strncasecmp(url, "https://", 8)) {
		if(err) {
			xasprintf(err, "Unsupported discovery URL `%s': use txt://, http:// or https://", url);
		}

		return false;
	}

	for list_each(discovery_source_t, s, &discovery_sources) {
		if(!strcmp(s->url, url)) {
			return true;
		}
	}

	discovery_source_t *s = xzalloc(sizeof(*s));
	s->url = xstrdup(url);

	/* txt://domain@name carries an explicit node name. */
	if(!strncasecmp(url, "txt://", 6)) {
		const char *host = url + 6;
		const char *at = strchr(host, '@');

		if(at && at[1]) {
			s->name = xstrdup(at + 1);
		}
	}

	list_insert_tail(&discovery_sources, s);
	discovery_enabled = true;
	return true;
}

void discovery_free_all(void) {
	discovery_init();
	list_empty_list(&discovery_sources);
	discovery_enabled = false;
}

discovery_entry_t *discovery_lookup(const char *name) {
	discovery_init();

	if(!name) {
		return NULL;
	}

	for list_each(discovery_source_t, s, &discovery_sources) {
		for list_each(discovery_entry_t, e, &s->entries) {
			if(e->name && !strcasecmp(e->name, name)) {
				return e;
			}
		}
	}

	return NULL;
}

char *discovery_fetch_url(const char *url, char **name_hint, char **err) {
	if(name_hint) {
		*name_hint = NULL;
	}

	if(err) {
		*err = NULL;
	}

	if(!strncasecmp(url, "txt://", 6)) {
		char *domain = xstrdup(url + 6);
		char *at = strchr(domain, '@');

		if(at) {
			if(name_hint && at[1]) {
				*name_hint = xstrdup(at + 1);
			}

			*at = 0;
		}

		char *result = dnstxt_lookup(domain, err);
		free(domain);
		return result;
	}

	if(!strncasecmp(url, "http://", 7) || !strncasecmp(url, "https://", 8)) {
		http_response_t response;

		if(!http_get(url, NULL, NULL, &response, err)) {
			return NULL;
		}

		if(response.status != 200) {
			if(err) {
				xasprintf(err, "HTTP request for %s returned status %d", url, response.status);
			}

			http_response_free(&response);
			return NULL;
		}

		char *body = response.body ? response.body : xstrdup("");
		response.body = NULL;
		http_response_free(&response);
		return body;
	}

	if(err) {
		xasprintf(err, "Unsupported discovery URL `%s'", url);
	}

	return NULL;
}

/*
  Refresh a single source.  Returns true if the source yielded usable data.
*/
bool discovery_refresh(discovery_source_t *s) {
	char *blob = NULL;
	char *name_hint = NULL;
	char *err = NULL;

	if(!strncasecmp(s->url, "http://", 7) || !strncasecmp(s->url, "https://", 8)) {
		http_response_t response;

		if(!http_get(s->url, s->etag, s->last_modified, &response, &err)) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Discovery %s: %s", s->url, err ? err : "unknown error");
			free(err);
			return false;
		}

		if(response.status == 304) {
			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Discovery %s: not modified", s->url);
			http_response_free(&response);
			s->last_update = now.tv_sec;
			return true;
		}

		if(response.status != 200) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Discovery %s: HTTP status %d", s->url, response.status);
			http_response_free(&response);
			return false;
		}

		blob = response.body ? response.body : xstrdup("");
		response.body = NULL;

		if(response.etag) {
			free(s->etag);
			s->etag = response.etag;
			response.etag = NULL;
		}

		if(response.last_modified) {
			free(s->last_modified);
			s->last_modified = response.last_modified;
			response.last_modified = NULL;
		}

		http_response_free(&response);
	} else {
		blob = discovery_fetch_url(s->url, &name_hint, &err);

		if(!blob) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Discovery %s: %s", s->url, err ? err : "unknown error");
			free(err);
			return false;
		}
	}

	list_t entries;
	list_setup(&entries, discovery_entry_free);
	discovery_parse_blob(blob, s->name ? s->name : name_hint, &entries);

	int count = 0;

	for list_each(discovery_entry_t, e, &entries) {
		if(e->name && check_id(e->name) && e->has_address) {
			count++;
		}
	}

	if(!count) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Discovery %s: no usable peers found", s->url);
		list_empty_list(&entries);
		free(blob);
		free(name_hint);
		return false;
	}

	list_empty_list(&s->entries);
	s->entries = entries;
	s->last_update = now.tv_sec;
	s->failures = 0;

	logger(DEBUG_CONNECTIONS, LOG_INFO, "Discovery %s: %d peer(s)", s->url, count);

	free(blob);
	free(name_hint);
	return true;
}
