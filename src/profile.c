/*
    profile.c -- declarative, file based node setup (like EasyTier's config)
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
 * A single file that describes a node, so that bringing a node up does not
 * require a pile of command line flags.  This mirrors EasyTier, where the
 * whole instance is described by one TOML file that can be shipped to a device
 * and edited in place.
 *
 * The format is INI-like sections with "key = value" lines, parsed with the
 * same conventions as tinc's own configuration files ('#' comments, quoted
 * values, whitespace around the separator).
 */

#include "system.h"

#include "conf.h"
#include "discovery.h"
#include "ecdsagen.h"
#include "fs.h"
#include "ifconfig.h"
#include "logger.h"
#include "names.h"
#include "oneline.h"
#include "profile.h"
#include "subnet.h"
#include "tincctl.h"
#include "utils.h"
#include "xalloc.h"

void profile_free(profile_t *profile) {
	if(!profile) {
		return;
	}

	free(profile->name);
	free(profile->address);
	free(profile->mac);
	free(profile->subnets);
	free(profile->user);
	free(profile->type);
	free(profile->iface);
	free(profile->bridge);
	free(profile->mode);
	free(profile->port);
	free(profile->public_address);
	free(profile->secret);
	free(profile->advertise_interface);

	list_empty_list(&profile->urls);
	list_empty_list(&profile->peers);

	free(profile);
}

static void profile_peer_free(const void *data) {
	const profile_peer_t *p = data;
	free(p->name);
	free(p->address);
	free(p->port);
	free(p->key);
	free(p->subnets);
}

/*
  Strip surrounding quotes and trailing whitespace from a value.  The same
  rules as tinc's own parser apply, so existing configuration habits carry over.
*/
static char *profile_value(const char *value) {
	char *result = xstrdup(value);

	/* Trailing comment: ';' or '#' only when preceded by whitespace, so that
	 * base64 keys containing '+' and '/' (or a '#' in a password) are never
	 * touched. */
	for(char *p = result; *p; p++) {
		if((*p == ';' || *p == '#') && p > result && (p[-1] == ' ' || p[-1] == '\t')) {
			*p = 0;
			break;
		}
	}

	size_t len = strlen(result);

	while(len && strchr(" \t\r\n", result[len - 1])) {
		result[--len] = 0;
	}

	if(len >= 2 && ((*result == '"' && result[len - 1] == '"')
	                || (*result == '\'' && result[len - 1] == '\''))) {
		result[len - 1] = 0;
		memmove(result, result + 1, len);
	}

	return result;
}

static bool profile_bool(const char *value, bool *result) {
	if(!strcasecmp(value, "yes") || !strcasecmp(value, "true") || !strcmp(value, "1")
	                || !strcasecmp(value, "on")) {
		*result = true;
		return true;
	}

	if(!strcasecmp(value, "no") || !strcasecmp(value, "false") || !strcmp(value, "0")
	                || !strcasecmp(value, "off")) {
		*result = false;
		return true;
	}

	return false;
}

/*
  Split "address/prefix" for the [node] Address key.  The interface wants the
  address, the host file wants a /32 Subnet (tinc requires a network address).
*/
static void profile_split_address(const char *value, char **address, char **prefix) {
	char *copy = xstrdup(value);
	char *slash = strchr(copy, '/');

	if(slash) {
		*slash++ = 0;

		if(*slash) {
			*prefix = xstrdup(slash);
		}
	}

	/* An optional ":port" is not meaningful for the interface address. */
	*address = copy;
}

profile_t *profile_load(const char *filename, char **err) {
	if(err) {
		*err = NULL;
	}

	FILE *fp = fopen(filename, "r");

	if(!fp) {
		if(err) {
			xasprintf(err, "Could not open profile %s: %s", filename, strerror(errno));
		}

		return NULL;
	}

	profile_t *profile = xzalloc(sizeof(*profile));

	/* Sensible defaults, matching `tinc up` without flags. */
	profile->type = xstrdup("tap");
	profile->iface = xstrdup("tinc");
	profile->mode = xstrdup("switch");
	profile->port = xstrdup("655");
	profile->interval = 300;
	profile->tls_verify = true;

	memset(&profile->urls, 0, sizeof(profile->urls));
	memset(&profile->peers, 0, sizeof(profile->peers));
	profile->peers.delete = profile_peer_free;

	/* Sections only steer which struct member a key lands in. */
	typedef enum section_t {
		SEC_NONE,
		SEC_NODE,
		SEC_INTERFACE,
		SEC_NETWORK,
		SEC_DISCOVERY,
		SEC_PEER,
	} section_t;

	section_t section = SEC_NONE;
	profile_peer_t *peer = NULL;
	char line[4096];
	int lineno = 0;
	bool ok = true;

	while(fgets(line, sizeof(line), fp)) {
		lineno++;

		size_t linelen = strlen(line);

		/* A value that did not fit in the buffer is a configuration error
		 * rather than something we silently truncate. */
		if(linelen == sizeof(line) - 1 && line[linelen - 1] != '\n') {
			if(err) {
				xasprintf(err, "%s:%d: line too long", filename, lineno);
			}

			ok = false;
			break;
		}

		char *p = line;
		p += strspn(p, " \t");

		if(!*p || *p == '\n' || *p == '\r' || *p == '#' || (*p == ';' && !strchr(p, '='))) {
			continue;
		}

		if(*p == '[') {
			char *close = strchr(p, ']');

			if(!close) {
				if(err) {
					xasprintf(err, "%s:%d: unterminated section header", filename, lineno);
				}

				ok = false;
				break;
			}

			*close = 0;
			p++;

			if(!strcasecmp(p, "node")) {
				section = SEC_NODE;
			} else if(!strcasecmp(p, "interface")) {
				section = SEC_INTERFACE;
			} else if(!strcasecmp(p, "network")) {
				section = SEC_NETWORK;
			} else if(!strcasecmp(p, "discovery")) {
				section = SEC_DISCOVERY;
			} else if(!strcasecmp(p, "peer")) {
				/* Every [peer] section starts a new peer. */
				peer = xzalloc(sizeof(*peer));
				list_insert_tail(&profile->peers, peer);
				section = SEC_PEER;
			} else if(err) {
				xasprintf(err, "%s:%d: unknown section [%s]", filename, lineno, p);
				ok = false;
				break;
			}

			continue;
		}

		size_t keylen = strcspn(p, "\t =");
		char *value = p + keylen;
		value += strspn(value, "\t ");

		if(*value == '=') {
			value++;
			value += strspn(value, "\t ");
		}

		p[keylen] = 0;

		if(!*value || *value == '\n') {
			if(err) {
				xasprintf(err, "%s:%d: missing value for `%s'", filename, lineno, p);
			}

			ok = false;
			break;
		}

		char *v = profile_value(value);

		if(!*v) {
			free(v);

			if(err) {
				xasprintf(err, "%s:%d: empty value for `%s'", filename, lineno, p);
			}

			ok = false;
			break;
		}

		/* Keys that are unique to a section are checked here; unknown keys are
		 * rejected so that typos do not silently produce a half configured
		 * node. */
		bool known = true;

		switch(section) {
		case SEC_NODE:

			if(!strcasecmp(p, "Name")) {
				free(profile->name);
				profile->name = v;
			} else if(!strcasecmp(p, "Address") || !strcasecmp(p, "IP")) {
				free(profile->address);
				profile->address = v;
			} else if(!strcasecmp(p, "MAC")) {
				free(profile->mac);
				profile->mac = v;
			} else if(!strcasecmp(p, "Subnet")) {
				if(profile->subnets) {
					char *joined = NULL;
					xasprintf(&joined, "%s\n%s", profile->subnets, v);
					free(profile->subnets);
					free(v);
					profile->subnets = joined;
				} else {
					profile->subnets = v;
				}
			} else if(!strcasecmp(p, "MTU")) {
				profile->mtu = atoi(v);
				free(v);
			} else if(!strcasecmp(p, "User")) {
				free(profile->user);
				profile->user = v;
			} else {
				known = false;
			}

			break;

		case SEC_INTERFACE:

			if(!strcasecmp(p, "Type")) {
				free(profile->type);
				profile->type = v;
			} else if(!strcasecmp(p, "Name")) {
				free(profile->iface);
				profile->iface = v;
			} else if(!strcasecmp(p, "Bridge")) {
				free(profile->bridge);
				profile->bridge = v;
			} else if(!strcasecmp(p, "MAC")) {
				free(profile->mac);
				profile->mac = v;
			} else {
				known = false;
			}

			break;

		case SEC_NETWORK:

			if(!strcasecmp(p, "Mode")) {
				free(profile->mode);
				profile->mode = v;
			} else if(!strcasecmp(p, "ListenPort") || !strcasecmp(p, "Port")) {
				free(profile->port);
				profile->port = v;
			} else if(!strcasecmp(p, "PublicAddress") || !strcasecmp(p, "Address")) {
				free(profile->public_address);
	free(profile->secret);
				profile->public_address = v;
			} else if(!strcasecmp(p, "Secret") || !strcasecmp(p, "NetworkSecret")
			                || !strcasecmp(p, "Password")) {
				free(profile->secret);
				profile->secret = v;
			} else if(!strcasecmp(p, "AdvertiseRoutes")) {
				if(!profile_bool(v, &profile->advertise_routes)) {
					if(err) {
						xasprintf(err, "%s:%d: AdvertiseRoutes must be yes or no", filename, lineno);
					}

					free(v);
					ok = false;
				}

				profile->set_advertise_routes = true;

				if(ok) {
					free(v);
				}
			} else if(!strcasecmp(p, "AdvertiseInterface")) {
				free(profile->advertise_interface);
				profile->advertise_interface = v;
			} else if(!strcasecmp(p, "AdvertiseInterval")) {
				char *end = NULL;
				long interval = strtol(v, &end, 10);

				if(!end || *end || interval < 5 || interval > 86400) {
					if(err) {
						xasprintf(err, "%s:%d: AdvertiseInterval must be 5..86400", filename, lineno);
					}

					free(v);
					ok = false;
				} else {
					profile->advertise_interval = (int) interval;
					free(v);
				}
			} else if(!strcasecmp(p, "AutoConnect")) {
				if(!profile_bool(v, &profile->autoconnect)) {
					if(err) {
						xasprintf(err, "%s:%d: AutoConnect must be yes or no", filename, lineno);
					}

					free(v);
					ok = false;
				}

				profile->set_autoconnect = true;

				if(ok) {
					free(v);
				}
			} else if(!strcasecmp(p, "TCPOnly")) {
				if(!profile_bool(v, &profile->tcponly)) {
					if(err) {
						xasprintf(err, "%s:%d: TCPOnly must be yes or no", filename, lineno);
					}

					free(v);
					ok = false;
				}

				profile->set_tcponly = true;

				if(ok) {
					free(v);
				}
			} else if(!strcasecmp(p, "RouteSubnets")) {
				if(!profile_bool(v, &profile->route_subnets)) {
					if(err) {
						xasprintf(err, "%s:%d: RouteSubnets must be yes or no", filename, lineno);
					}

					free(v);
					ok = false;
				}

				profile->set_route_subnets = true;

				if(ok) {
					free(v);
				}
			} else {
				known = false;
			}

			break;

		case SEC_DISCOVERY:

			if(!strcasecmp(p, "URL") || !strcasecmp(p, "Discovery")) {
				list_insert_tail(&profile->urls, v);
			} else if(!strcasecmp(p, "Interval")) {
				profile->interval = atoi(v);
				free(v);
			} else if(!strcasecmp(p, "TLSVerify")) {
				if(!profile_bool(v, &profile->tls_verify)) {
					if(err) {
						xasprintf(err, "%s:%d: TLSVerify must be yes or no", filename, lineno);
					}

					free(v);
					ok = false;
				}

				profile->set_tls_verify = true;

				if(ok) {
					free(v);
				}
			} else {
				known = false;
			}

			break;

		case SEC_PEER:

			if(!peer) {
				known = false;
				break;
			}

			if(!strcasecmp(p, "Name")) {
				free(peer->name);
				peer->name = v;
			} else if(!strcasecmp(p, "Address")) {
				free(peer->address);
				peer->address = v;
			} else if(!strcasecmp(p, "Port")) {
				free(peer->port);
				peer->port = v;
			} else if(!strcasecmp(p, "Key") || !strcasecmp(p, "Ed25519PublicKey")) {
				free(peer->key);
				peer->key = v;
			} else if(!strcasecmp(p, "Subnet")) {
				if(peer->subnets) {
					char *joined = NULL;
					xasprintf(&joined, "%s\n%s", peer->subnets, v);
					free(peer->subnets);
					free(v);
					peer->subnets = joined;
				} else {
					peer->subnets = v;
				}
			} else {
				known = false;
			}

			break;

		default:
			known = false;
		}

		if(!known) {
			if(err) {
				xasprintf(err, "%s:%d: unknown key `%s'", filename, lineno, p);
			}

			free(v);
			ok = false;
			break;
		}

		if(!ok) {
			break;
		}
	}

	fclose(fp);

	if(!ok) {
		profile_free(profile);
		return NULL;
	}

	/* Validate what we got. */
	if(!profile->name || !*profile->name) {
		if(err) {
			xasprintf(err, "%s: [node] Name is required", filename);
		}

		profile_free(profile);
		return NULL;
	}

	if(!check_id(profile->name)) {
		if(err) {
			xasprintf(err, "%s: invalid node name `%s' (only a-z, A-Z, 0-9, _ and - are allowed)", filename, profile->name);
		}

		profile_free(profile);
		return NULL;
	}

	for list_each(profile_peer_t, p, &profile->peers) {
		if(!p->address) {
			if(err) {
				xasprintf(err, "%s: every [peer] section needs an Address", filename);
			}

			profile_free(profile);
			return NULL;
		}
	}

	return profile;
}

/* --- Materialising a profile ------------------------------------------- */

static bool profile_strbuf_add(FILE *f, const char *fmt, ...) ATTR_FORMAT(printf, 2, 3);
static bool profile_strbuf_add(FILE *f, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	int r = vfprintf(f, fmt, ap);
	va_end(ap);
	return r >= 0;
}

/* Write hosts/<name> for every peer described in the profile, preserving
 * any keys (Ed25519PublicKey + RSA block) the daemon learned at runtime so
 * re-materializing does not break the data plane. */
static bool profile_write_peers(const profile_t *profile) {
	for list_each(profile_peer_t, p, &profile->peers) {
		if(!p->name || !check_id(p->name)) {
			fprintf(stderr, "Warning: skipping a [peer] without a valid Name\n");
			continue;
		}

		if(!strcmp(p->name, profile->name)) {
			continue;
		}

		char fname[PATH_MAX];
		snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, p->name);

		char tmpname[PATH_MAX];
		snprintf(tmpname, sizeof(tmpname), "%s.tmp", fname);

		FILE *old = fopen(fname, "r");
		FILE *f = fopen(tmpname, "w");

		if(!f) {
			if(old) {
				fclose(old);
			}

			fprintf(stderr, "Could not write %s: %s\n", tmpname, strerror(errno));
			return false;
		}

		/* Copy the old file, dropping Address/Subnet lines (rewritten below)
		 * and dropping an Ed25519PublicKey only when the profile now carries
		 * its own key.  RSA blocks are always kept. */
		bool in_rsa = false;

		if(old) {
			char line[1024];

			while(fgets(line, sizeof line, old)) {
				if(strstr(line, "-----BEGIN")) {
					in_rsa = true;
				}

				if(in_rsa) {
					fputs(line, f);

					if(strstr(line, "-----END")) {
						in_rsa = false;
					}

					continue;
				}

				if(!strncasecmp(line, "Ed25519PublicKey", 16)) {
					if(!p->key) {
						fputs(line, f);
					}

					continue;
				}

				if(!strncasecmp(line, "Address", 7)) {
					if(!p->address) {
						fputs(line, f);
					}

					continue;
				}

				if(!strncasecmp(line, "Subnet", 6)) {
					if(!p->subnets) {
						fputs(line, f);
					}

					continue;
				}

				fputs(line, f);
			}

			fclose(old);
		}

		/* Rewrite Address from the profile ("address:port", "address port"
		 * and "address" are all accepted). */
		if(p->address) {
			char *address = xstrdup(p->address);
			char *port = NULL;
			char *colon = strrchr(address, ':');

			if(colon && !strchr(colon + 1, ':')) {
				*colon++ = 0;
				port = colon;
			} else {
				char *space = strchr(address, ' ');

				if(space) {
					*space++ = 0;
					port = space;
				}
			}

			profile_strbuf_add(f, "Address = %s %s\n", address,
				port && *port ? port : (p->port && *p->port ? p->port : profile->port));
			free(address);
		}

		if(p->key) {
			profile_strbuf_add(f, "Ed25519PublicKey = %s\n", p->key);
		}

		if(p->subnets) {
			char *copy = xstrdup(p->subnets);
			char *saveptr = NULL;

			for(char *sub = strtok_r(copy, "\n", &saveptr); sub; sub = strtok_r(NULL, "\n", &saveptr)) {
				if(*sub) {
					profile_strbuf_add(f, "Subnet = %s\n", sub);
				}
			}

			free(copy);
		}

		fclose(f);

		if(rename(tmpname, fname)) {
			fprintf(stderr, "Could not rename %s to %s: %s\n", tmpname, fname, strerror(errno));
			unlink(tmpname);
			return false;
		}
	}

	return true;
}

int profile_up(const char *filename, bool start, bool force) {
	char *err = NULL;
	profile_t *profile = profile_load(filename, &err);

	if(!profile) {
		fprintf(stderr, "%s\n", err ? err : "Invalid profile");
		free(err);
		return 1;
	}

	if(!makedirs(DIR_CONFBASE | DIR_HOSTS | DIR_CACHE)) {
		profile_free(profile);
		return 1;
	}

	/* Translate the profile into the on-disk configuration tincd expects. */
	up_options_t opts;
	memset(&opts, 0, sizeof(opts));
	opts.name = profile->name;
	opts.iface = profile->iface;
	opts.bridge = profile->bridge;
	opts.mac = profile->mac;
	opts.mode = profile->mode;
	opts.address = profile->public_address;
	opts.subnets = profile->subnets;
	opts.mtu = profile->mtu;
	opts.secret = profile->secret;
	opts.advertise_routes = profile->advertise_routes;
	opts.advertise_interface = profile->advertise_interface;
	opts.advertise_interval = profile->advertise_interval;
	opts.tcponly = profile->tcponly;
	opts.route_subnets = profile->route_subnets;
	opts.user = profile->user;
	opts.start = start;
	opts.force = force;

	/* The interface address keeps its prefix; the Subnet is a /32. */
	char *iface_address = NULL;
	char *prefix = NULL;

	if(profile->address) {
		profile_split_address(profile->address, &iface_address, &prefix);
		opts.ipv4 = iface_address;
		opts.prefix = prefix ? prefix : "24";
	}

	char **urls = NULL;
	int urlcount = 0;

	for list_each(char, url, &profile->urls) {
		urls = xrealloc(urls, sizeof(*urls) * (urlcount + 1));
		urls[urlcount++] = url;
	}

	opts.discovery = urls;
	opts.discovery_count = urlcount;

	int result = 1;

	if(oneline_write_config(&opts, profile->port, profile->interval, profile->tls_verify, profile->set_tls_verify)) {
		if(oneline_ensure_keys(profile->name) && oneline_write_subnets(&opts)
		                && profile_write_peers(profile)) {
			printf("Configuration for %s written to %s\n", profile->name, confbase);
			result = 0;

			if(start) {
				result = oneline_start_daemon(&opts, profile->port, force);
			}
		}
	}

	free(urls);
	free(iface_address);
	free(prefix);
	profile_free(profile);

	return result;
}
