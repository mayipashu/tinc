/*
    advertise.c -- advertise this host's own network prefixes to the net
    Copyright (C) 2026 the tinc authors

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

#include "advertise.h"

#ifndef HAVE_WINDOWS
#include <ifaddrs.h>
#endif

#ifdef __linux__
#include <net/route.h>
#endif

#include "conf.h"
#include "connection.h"
#include "logger.h"
#include "net.h"
#include "node.h"
#include "protocol.h"
#include "subnet.h"
#include "xalloc.h"

bool advertise_routes = false;
char *advertise_interface = NULL;
int advertise_interval = 60;

/* Prefixes we have advertised, so that a prefix which disappears can be
 * withdrawn again instead of lingering in everybody's routing table. */
static splay_tree_t advertised_tree;
static timeout_t advertise_timeout;

static void advertise_timeout_handler(void *data);

/* Interface filter: a comma separated list, empty means every interface. */
static bool interface_allowed(const char *name) {
	if(!advertise_interface || !*advertise_interface) {
		return true;
	}

	const char *p = advertise_interface;

	while(*p) {
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);

		while(len && (*p == ' ' || *p == '\t')) {
			p++;
			len--;
		}

		while(len && (p[len - 1] == ' ' || p[len - 1] == '\t')) {
			len--;
		}

		if(len && len == strlen(name) && !strncmp(p, name, len)) {
			return true;
		}

		if(!comma) {
			break;
		}

		p = comma + 1;
	}

	return false;
}

/* Number of leading bits set in a netmask. */
static int prefix_from_mask(const uint8_t *mask, size_t len) {
	int bits = 0;

	for(size_t i = 0; i < len; i++) {
		uint8_t byte = mask[i];

		while(byte & 0x80) {
			bits++;
			byte <<= 1;
		}
	}

	return bits;
}

static void consider(splay_tree_t *fresh, const char *name, int family, const struct sockaddr *addr, const struct sockaddr *netmask) {
	subnet_t *s = new_subnet();
	s->weight = DEFAULT_SUBNET_WEIGHT;

	if(family == AF_INET) {
		const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
		const struct sockaddr_in *m = (const struct sockaddr_in *)netmask;

		if(!m || a->sin_addr.s_addr == htonl(INADDR_ANY)) {
			goto drop;
		}

		memcpy(&s->net.ipv4.address, &a->sin_addr, sizeof(ipv4_t));
		s->net.ipv4.prefixlength = prefix_from_mask((const uint8_t *)&m->sin_addr, sizeof(ipv4_t));
		s->type = SUBNET_IPV4;

		if(!s->net.ipv4.prefixlength) {
			goto drop;
		}

		/* Keep only the prefix, the host bits are noise. */
		mask(&s->net.ipv4.address, s->net.ipv4.prefixlength, sizeof(ipv4_t));
	} else if(family == AF_INET6) {
		const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
		const struct sockaddr_in6 *m = (const struct sockaddr_in6 *)netmask;

		if(!m || IN6_IS_ADDR_UNSPECIFIED(&a->sin6_addr) || IN6_IS_ADDR_LOOPBACK(&a->sin6_addr)) {
			goto drop;
		}

		/* Link-local addresses are only meaningful on the local segment. */
		if(IN6_IS_ADDR_LINKLOCAL(&a->sin6_addr)) {
			goto drop;
		}

		memcpy(&s->net.ipv6.address, &a->sin6_addr, sizeof(ipv6_t));
		s->net.ipv6.prefixlength = prefix_from_mask((const uint8_t *)&m->sin6_addr, sizeof(ipv6_t));
		s->type = SUBNET_IPV6;

		if(!s->net.ipv6.prefixlength) {
			goto drop;
		}

		mask(&s->net.ipv6.address, s->net.ipv6.prefixlength, sizeof(ipv6_t));
	} else {
		goto drop;
	}

	/* Two interfaces can carry the same prefix; advertise it once. */
	if(splay_search(fresh, s)) {
		goto drop;
	}

	splay_insert(fresh, s);
	logger(DEBUG_TRAFFIC, LOG_DEBUG, "Prefix on %s is a candidate", name);
	return;

drop:
	free_subnet(s);
}

/* Prefixes the interfaces actually have. */
static void collect_interfaces(splay_tree_t *fresh) {
#ifndef HAVE_WINDOWS
	struct ifaddrs *interfaces;

	if(getifaddrs(&interfaces)) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Could not enumerate interfaces: %s", strerror(errno));
		return;
	}

	for(struct ifaddrs *i = interfaces; i; i = i->ifa_next) {
		if(!i->ifa_name || !i->ifa_addr) {
			continue;
		}

		if(!(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK)) {
			continue;
		}

		if(!interface_allowed(i->ifa_name)) {
			continue;
		}

		int family = i->ifa_addr->sa_family;

		if(family != AF_INET && family != AF_INET6) {
			continue;
		}

		consider(fresh, i->ifa_name, family, i->ifa_addr, i->ifa_netmask);
	}

	freeifaddrs(interfaces);
#else
	(void)fresh;
#endif
}

#ifdef __linux__
/* "/proc/net/route" prints addresses as host-order hex, i.e. reversed. */
static void route_hex_to_ipv4(const char *hex, ipv4_t *address) {
	uint8_t bytes[sizeof(ipv4_t)];

	for(size_t i = 0; i < sizeof(bytes); i++) {
		char pair[3] = {hex[2 * i], hex[2 * i + 1], 0};
		bytes[i] = (uint8_t)strtoul(pair, NULL, 16);
	}

	for(size_t i = 0; i < sizeof(bytes); i++) {
		address->x[i] = bytes[sizeof(bytes) - 1 - i];
	}
}

/*
  Connected (non-gateway) routes.

  The interface addresses above only cover prefixes we are a member of.  A host
  that acts as a gateway for a segment it has no address in (a router behind
  the VPN, say) only shows up here, and that is exactly the case where the
  segment has to be advertised by us.
*/
static void collect_connected_routes(splay_tree_t *fresh) {
	FILE *f = fopen("/proc/net/route", "r");

	if(!f) {
		return;
	}

	char line[256];

	if(!fgets(line, sizeof(line), f)) {
		fclose(f);
		return;
	}

	while(fgets(line, sizeof(line), f)) {
		char iface[IFNAMSIZ];
		char destination[16];
		char gateway[16];
		unsigned long flags;
		char netmask[16];

		if(sscanf(line, "%15s %15s %15s %lx %*s %*s %*s %15s",
		          iface, destination, gateway, &flags, netmask) != 5) {
			continue;
		}

		if(!interface_allowed(iface)) {
			continue;
		}

		/* Only directly attached prefixes: no gateway, up, not a reject. */
		if(strcmp(gateway, "00000000") || !(flags & RTF_UP) || (flags & RTF_REJECT)) {
			continue;
		}

		if(!strcmp(netmask, "00000000")) {
			continue;
		}

		ipv4_t address, maskaddr;
		route_hex_to_ipv4(destination, &address);
		route_hex_to_ipv4(netmask, &maskaddr);

		int prefixlength = prefix_from_mask((const uint8_t *)&maskaddr, sizeof(ipv4_t));

		/* Host routes come from the interface addresses already. */
		if(prefixlength < 1 || prefixlength > 30) {
			continue;
		}

		subnet_t *s = new_subnet();
		s->type = SUBNET_IPV4;
		s->weight = DEFAULT_SUBNET_WEIGHT;
		memcpy(&s->net.ipv4.address, &address, sizeof(ipv4_t));
		s->net.ipv4.prefixlength = prefixlength;
		mask(&s->net.ipv4.address, prefixlength, sizeof(ipv4_t));

		if(splay_search(fresh, s)) {
			free_subnet(s);
			continue;
		}

		splay_insert(fresh, s);
	}

	fclose(f);
}
#endif

/* Stop advertising one prefix and forget about it. */
static void withdraw(subnet_t *s) {
	if(lookup_subnet(myself, s) == s) {
		send_del_subnet(everyone, s);
		subnet_update(myself, s, false);
		subnet_del(myself, s);
	}
}

/*
  Compare two prefixes by what they mean on the wire.

  subnet_compare() also looks at the owner and the weight, and short-circuits to
  "equal" as soon as one side has no owner, which makes it useless for matching
  a freshly collected prefix against one we already advertise.  Only the type,
  the prefix length and the address decide here.
*/
static bool prefix_equal(const subnet_t *a, const subnet_t *b) {
	if(a->type != b->type) {
		return false;
	}

	switch(a->type) {
	case SUBNET_IPV4:
		return a->net.ipv4.prefixlength == b->net.ipv4.prefixlength
		       && !memcmp(&a->net.ipv4.address, &b->net.ipv4.address, sizeof(ipv4_t));

	case SUBNET_IPV6:
		return a->net.ipv6.prefixlength == b->net.ipv6.prefixlength
		       && !memcmp(&a->net.ipv6.address, &b->net.ipv6.address, sizeof(ipv6_t));

	case SUBNET_MAC:
		return !memcmp(&a->net.mac.address, &b->net.mac.address, sizeof(mac_t));
	}

	return false;
}

/* The first entry of tree that means the same prefix as s. */
static subnet_t *find_prefix_in(splay_tree_t *tree, const subnet_t *s) {
	for splay_each(subnet_t, a, tree) {
		if(prefix_equal(a, s)) {
			return a;
		}
	}

	return NULL;
}

static void advertise_timeout_handler(void *data) {
	(void)data;
	advertise_rescan();
	timeout_set(&advertise_timeout, &(struct timeval) {
		advertise_interval, 0
	});
}

void advertise_rescan(void) {
	if(!advertise_routes) {
		return;
	}

	splay_tree_t fresh;
	memset(&fresh, 0, sizeof(fresh));
	fresh.compare = (splay_compare_t) subnet_compare;

	collect_interfaces(&fresh);
#ifdef __linux__
	collect_connected_routes(&fresh);
#endif

	logger(DEBUG_TRAFFIC, LOG_DEBUG, "Rescan: %u advertised, %u present", advertised_tree.count, fresh.count);

	/* Newly seen prefixes. */
	for splay_each(subnet_t, s, &fresh) {
		subnet_t *known = find_prefix_in(&advertised_tree, s);

		if(known) {
			/*
			  The prefix is already ours.  A reload removes every subnet from
			  the tree before re-reading the configuration, so re-insert it
			  when it has gone missing rather than advertising twice.
			*/
			if(lookup_subnet(myself, known) == known) {
				continue;
			}

			subnet_add(myself, known);
			send_add_subnet(everyone, known);
			subnet_update(myself, known, true);
			continue;
		}

		char netstr[MAXNETSTR];

		if(net2str(netstr, sizeof(netstr), s)) {
			logger(DEBUG_TRAFFIC, LOG_INFO, "Advertising prefix %s", netstr);
		}

		subnet_add(myself, s);
		send_add_subnet(everyone, s);
		subnet_update(myself, s, true);
		splay_insert(&advertised_tree, s);
	}

	/* Prefixes that disappeared. */
	for splay_each(subnet_t, s, &advertised_tree) {
		if(find_prefix_in(&fresh, s)) {
			continue;
		}

		char netstr[MAXNETSTR];

		if(net2str(netstr, sizeof(netstr), s)) {
			logger(DEBUG_TRAFFIC, LOG_INFO, "Withdrawing advertised prefix %s", netstr);
		}

		/*
		  Unlink from our bookkeeping first: withdraw() ends in subnet_del(),
		  and the global subnet tree frees its entries, so s does not exist
		  once it has run.
		*/
		splay_delete(&advertised_tree, s);
		withdraw(s);
	}

	/* Whatever is left in fresh already lives in advertised_tree. */
	for splay_each(subnet_t, s, &fresh) {
		if(!find_prefix_in(&advertised_tree, s)) {
			free_subnet(s);
		}
	}

	splay_empty_tree(&fresh);
}

void advertise_init(void) {
	memset(&advertised_tree, 0, sizeof(advertised_tree));
	advertised_tree.compare = (splay_compare_t) subnet_compare;

	if(!advertise_routes) {
		return;
	}

	advertise_rescan();

	timeout_add(&advertise_timeout, &advertise_timeout_handler, NULL, &(struct timeval) {
		advertise_interval, 0
	});
}

/*
  Drop the bookkeeping without touching the subnets.

  Called when the configuration is reloaded while strictsubnets is off: the
  reload removes every subnet of ourselves from the tree, so the pointers we
  hold stop being ours.  The next rescan re-advertises from scratch.
*/
void advertise_forget_all(void) {
	/*
	  The subnets themselves are already gone at this point, so nothing here
	  may compare them: splay_empty_tree() only walks the node list.
	*/
	splay_empty_tree(&advertised_tree);
}

void advertise_exit(void) {
	timeout_del(&advertise_timeout);

	if(!advertise_routes) {
		return;
	}

	for splay_each(subnet_t, s, &advertised_tree) {
		/* Same as in advertise_rescan(): subnet_del() frees s. */
		splay_delete(&advertised_tree, s);
		withdraw(s);
	}

	splay_empty_tree(&advertised_tree);
}
