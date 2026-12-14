/*
    address_cache.c -- Manage cache of recently seen addresses
    Copyright (C) 2018 Guus Sliepen <guus@tinc-vpn.org>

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

#include "address_cache.h"
#include "asyncjob.h"
#include "conf.h"
#include "names.h"
#include "netutl.h"
#include "xalloc.h"

static const unsigned int NOT_CACHED = UINT_MAX;

// Find edges pointing to this node, and use them to build a list of unique, known addresses.
static struct addrinfo *get_known_addresses(node_t *n) {
	struct addrinfo *ai = NULL;
	struct addrinfo *oai = NULL;

	for splay_each(edge_t, e, &n->edge_tree) {
		if(!e->reverse) {
			continue;
		}

		bool found = false;

		for(struct addrinfo *aip = ai; aip; aip = aip->ai_next) {
			if(!sockaddrcmp(&e->reverse->address, (sockaddr_t *)aip->ai_addr)) {
				found = true;
				break;
			}
		}

		if(found) {
			continue;
		}

		oai = ai;
		ai = xzalloc(sizeof(*ai));
		ai->ai_family = e->reverse->address.sa.sa_family;
		ai->ai_socktype = SOCK_STREAM;
		ai->ai_protocol = IPPROTO_TCP;
		ai->ai_addrlen = SALEN(e->reverse->address.sa);
		ai->ai_addr = xmalloc(ai->ai_addrlen);
		memcpy(ai->ai_addr, &e->reverse->address, ai->ai_addrlen);
		ai->ai_next = oai;
	}

	return ai;
}

static void free_known_addresses(struct addrinfo *ai) {
	for(struct addrinfo *aip = ai, *next; aip; aip = next) {
		next = aip->ai_next;
		free(aip->ai_addr);
		free(aip);
	}
}


/*
  Resolving a host name is the one part of picking a peer address that can
  block for seconds, so it happens on a worker thread.  Numeric addresses skip
  that entirely: inet_pton() cannot block and keeps the common case synchronous.
*/
static bool host_is_numeric(const char *host) {
	struct in_addr v4;
	struct in6_addr v6;

	if(host[0] == '[') {
		size_t len = strlen(host);

		if(len > 2 && host[len - 1] == ']') {
			char *copy = xstrdup(host + 1);
			copy[len - 2] = 0;
			bool ok = inet_pton(AF_INET6, copy, &v6) == 1;
			free(copy);
			return ok;
		}
	}

	return inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1;
}

/* Copy a getaddrinfo() result into nodes this file owns, so the cache can keep
 * freeing them with free_known_addresses() instead of freeaddrinfo(). */
static struct addrinfo *copy_addrinfo_list(struct addrinfo *src) {
	struct addrinfo *ai = NULL;

	for(struct addrinfo *aip = src; aip; aip = aip->ai_next) {
		struct addrinfo *oai = ai;

		ai = xzalloc(sizeof(*ai));
		ai->ai_family = aip->ai_family;
		ai->ai_socktype = aip->ai_socktype;
		ai->ai_protocol = aip->ai_protocol;
		ai->ai_addrlen = aip->ai_addrlen;
		ai->ai_addr = xmalloc(ai->ai_addrlen);
		memcpy(ai->ai_addr, aip->ai_addr, ai->ai_addrlen);
		ai->ai_next = oai;
	}

	return ai;
}


/* Resolve a numeric address and convert the result into cache-owned nodes, so
 * that free_known_addresses() remains the only way these lists are released. */
static struct addrinfo *resolve_numeric(const char *address, const char *port) {
	struct addrinfo *raw = str2addrinfo(address, port, SOCK_STREAM);

	if(!raw) {
		return NULL;
	}

	struct addrinfo *ai = copy_addrinfo_list(raw);
	freeaddrinfo(raw);
	return ai;
}

typedef struct addr_lookup_t {
	address_cache_t *cache;
	char *host;
	char *port;
	struct addrinfo *result;   /* filled by the worker, NULL on failure */
} addr_lookup_t;

static void addr_lookup_free(addr_lookup_t *l) {
	free(l->host);
	free(l->port);
	free(l);
}

/* Runs on the worker thread: no shared state is touched. */
static void *addr_lookup_work(void *arg) {
	addr_lookup_t *l = arg;
	struct addrinfo hint = {0};
	struct addrinfo *ai = NULL;

	hint.ai_family = addressfamily;
	hint.ai_socktype = SOCK_STREAM;

	if(getaddrinfo(l->host, l->port, &hint, &ai) == 0) {
		l->result = ai;
	}

	return NULL;
}

/* Runs on the event loop. */
static void addr_lookup_done(void *arg) {
	addr_lookup_t *l = arg;
	address_cache_t *cache = l->cache;

	if(cache->lookup == l) {
		cache->lookup = NULL;
	}

	if(cache->closing) {
		/* close_address_cache() deferred the free to us. */
		if(l->result) {
			freeaddrinfo(l->result);
		}

		addr_lookup_free(l);
		close_address_cache(cache);
		return;
	}

	if(cache->lookup) {
		/* A newer lookup replaced this one (reset_address_cache); drop it. */
		if(l->result) {
			freeaddrinfo(l->result);
		}

		addr_lookup_free(l);
		return;
	}

	if(l->result && !cache->ai) {
		cache->aip = cache->ai = copy_addrinfo_list(l->result);
		freeaddrinfo(l->result);
		cache->lookup_failed = false;
	} else {
		if(l->result) {
			freeaddrinfo(l->result);
		}

		cache->lookup_failed = true;
	}

	addr_lookup_free(l);
}

/* Start resolving host:port in the background. Returns false when no worker
 * was available, in which case the caller should resolve synchronously. */
static bool addr_lookup_start(address_cache_t *cache, const char *host, const char *port) {
	addr_lookup_t *l = xzalloc(sizeof(*l));
	l->cache = cache;
	l->host = xstrdup(host);
	l->port = xstrdup(port);

	cache->lookup = l;

	if(!async_run(addr_lookup_work, addr_lookup_done, l)) {
		/* async_run() ran the callbacks inline: cache->ai is filled in or
		 * lookup_failed is set, and cache->lookup is already NULL. */
		return false;
	}

	return true;
}

static unsigned int find_cached(address_cache_t *cache, const sockaddr_t *sa) {
	for(unsigned int i = 0; i < cache->data.used; i++)
		if(!sockaddrcmp(&cache->data.address[i], sa)) {
			return i;
		}

	return NOT_CACHED;
}

void add_recent_address(address_cache_t *cache, const sockaddr_t *sa) {
	// Check if it's already cached
	unsigned int pos = find_cached(cache, sa);

	// It's in the first spot, so nothing to do
	if(pos == 0) {
		return;
	}

	logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Caching recent address for %s", cache->node->name);

	// Shift everything, move/add the address to the first slot
	if(pos == NOT_CACHED) {
		if(cache->data.used < MAX_CACHED_ADDRESSES) {
			cache->data.used++;
		}

		pos = cache->data.used - 1;
	}

	memmove(&cache->data.address[1], &cache->data.address[0], pos * sizeof(cache->data.address[0]));

	cache->data.address[0] = *sa;

	// Write the cache
	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "cache" SLASH "%s", confbase, cache->node->name);
	FILE *fp = fopen(fname, "wb");

	if(fp) {
		fwrite(&cache->data, sizeof(cache->data), 1, fp);
		fclose(fp);
	}
}

const sockaddr_t *get_recent_address(address_cache_t *cache) {
	// Check if there is an address in our cache of recently seen addresses
	if(cache->tried < cache->data.used) {
		return &cache->data.address[cache->tried++];
	}

	// Next, check any recently seen addresses not in our cache
	while(cache->tried == cache->data.used) {
		if(!cache->ai) {
			cache->aip = cache->ai = get_known_addresses(cache->node);
		}

		if(cache->ai) {
			if(cache->aip) {
				sockaddr_t *sa = (sockaddr_t *)cache->aip->ai_addr;
				cache->aip = cache->aip->ai_next;

				if(find_cached(cache, sa) != NOT_CACHED) {
					continue;
				}

				return sa;
			} else {
				free_known_addresses(cache->ai);
				cache->ai = NULL;
			}
		}

		cache->tried++;
	}

	// Otherwise, check if there are any known Address statements
	if(!cache->config_tree) {
		cache->config_tree = create_configuration();
		read_host_config(cache->config_tree, cache->node->name, false);
		cache->cfg = lookup_config(cache->config_tree, "Address");
	}

	while(cache->cfg && !cache->aip) {
		char *address, *port;

		get_config_string(cache->cfg, &address);

		char *space = strchr(address, ' ');

		if(space) {
			port = xstrdup(space + 1);
			*space = 0;
		} else {
			if(!get_config_string(lookup_config(cache->config_tree, "Port"), &port)) {
				port = xstrdup("655");
			}
		}

		if(cache->ai) {
			free_known_addresses(cache->ai);
			cache->ai = NULL;
			cache->aip = NULL;
		}

		if(host_is_numeric(address)) {
			cache->aip = cache->ai = resolve_numeric(address, port);
			cache->lookup_failed = false;
		} else if(cache->lookup) {
			/* Still resolving: report nothing yet, the caller retries. */
			free(address);
			free(port);
			return NULL;
		} else if(!cache->lookup_failed) {
			bool started = addr_lookup_start(cache, address, port);

			if(started) {
				free(address);
				free(port);
				return NULL;
			}

			/* No worker thread: async_run() already resolved it inline. */
			if(!cache->ai) {
				cache->aip = cache->ai = resolve_numeric(address, port);
			}
		}

		free(address);
		free(port);

		cache->cfg = lookup_config_next(cache->config_tree, cache->cfg);
	}

	if(cache->ai) {
		if(cache->aip) {
			sockaddr_t *sa = (sockaddr_t *)cache->aip->ai_addr;

			cache->aip = cache->aip->ai_next;
			return sa;
		} else {
			free_known_addresses(cache->ai);
			cache->ai = NULL;
		}
	}

	// We're all out of addresses.
	exit_configuration(cache->config_tree);
	cache->config_tree = NULL;

	return NULL;
}

address_cache_t *open_address_cache(node_t *node) {
	address_cache_t *cache = xmalloc(sizeof(*cache));
	cache->node = node;

	// Try to open an existing address cache
	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "cache" SLASH "%s", confbase, node->name);
	FILE *fp = fopen(fname, "rb");

	if(!fp || fread(&cache->data, sizeof(cache->data), 1, fp) != 1 || cache->data.version != ADDRESS_CACHE_VERSION) {
		memset(&cache->data, 0, sizeof(cache->data));
	}

	if(fp) {
		fclose(fp);
	}

	// Ensure we have a valid state
	cache->config_tree = NULL;
	cache->cfg = NULL;
	cache->ai = NULL;
	cache->aip = NULL;
	cache->lookup = NULL;
	cache->lookup_failed = false;
	cache->closing = false;
	cache->tried = 0;
	cache->data.version = ADDRESS_CACHE_VERSION;

	if(cache->data.used > MAX_CACHED_ADDRESSES) {
		cache->data.used = 0;
	}

	return cache;
}

void reset_address_cache(address_cache_t *cache) {
	if(cache->config_tree) {
		exit_configuration(cache->config_tree);
		cache->config_tree = NULL;
	}

	if(cache->ai) {
		free_known_addresses(cache->ai);
	}

	cache->config_tree = NULL;
	cache->cfg = NULL;
	cache->ai = NULL;
	cache->aip = NULL;
	/* A lookup in flight keeps a pointer to this cache; dropping our
	 * reference makes its completion callback discard the result. */
	cache->lookup = NULL;
	cache->lookup_failed = false;
	cache->tried = 0;
}

void close_address_cache(address_cache_t *cache) {
	if(cache->config_tree) {
		exit_configuration(cache->config_tree);
		cache->config_tree = NULL;
	}

	if(cache->ai) {
		free_known_addresses(cache->ai);
		cache->ai = NULL;
		cache->aip = NULL;
	}

	if(cache->lookup) {
		/* The worker still holds a pointer to this cache, so the completion
		 * callback performs the actual free. */
		cache->closing = true;
		return;
	}

	free(cache);
}
