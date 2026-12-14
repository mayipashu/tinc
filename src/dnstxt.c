/*
    dnstxt.c -- minimal, portable DNS TXT record lookup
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
 * A tiny, dependency free DNS client that only knows how to ask for TXT
 * records.  It exists because tinc should work on musl (OpenWrt routers are
 * the main target of this fork) where res_query()/libresolv is not available,
 * and because we want full control over the timeout so a broken resolver never
 * stalls the network thread for the default glibc retry budget.
 *
 * The resolver address is taken from /etc/resolv.conf, so that behaviour
 * matches the rest of the system (including DNS servers pushed by DHCP/PPP).
 * Both UDP and TCP are used; TCP is needed because a TXT record with a public
 * key easily exceeds the 512 byte UDP payload limit.
 */

#include "system.h"

#include "dnstxt.h"
#include "logger.h"
#include "netutl.h"
#include "random.h"
#include "utils.h"
#include "xalloc.h"

#define DNS_TYPE_TXT 16
#define DNS_CLASS_IN 1
#define DNS_MAX_PACKET 65535
#define DNS_TIMEOUT_MS 4000

/* Query flags */
static const uint8_t dns_header_rd[] = {0x01, 0x00};

typedef struct dns_server_t {
	sockaddr_t sa;
	char *name;
} dns_server_t;

static list_t dns_servers;
static bool servers_loaded;

static void dns_server_free(const void *data) {
	const dns_server_t *s = data;
	free(s->name);
}

static void dns_add_server(list_t *list, const char *address, const char *port) {
	if(!address || !*address) {
		return;
	}

	sockaddr_t sa = str2sockaddr(address, port);

	if(sa.sa.sa_family == AF_UNSPEC || sa.sa.sa_family == AF_UNKNOWN) {
		sockaddrfree(&sa);
		return;
	}

	for list_each(dns_server_t, s, list) {
		if(!sockaddrcmp(&s->sa, &sa)) {
			sockaddrfree(&sa);
			return;
		}
	}

	dns_server_t *s = xzalloc(sizeof(*s));
	s->sa = sa;
	s->name = xstrdup(address);
	list_insert_tail(list, s);
}

/*
  Read /etc/resolv.conf.  Deliberately forgiving: any line we do not
  understand is skipped, and a missing file just means "no servers".
*/
static void load_dns_servers(void) {
	if(servers_loaded) {
		return;
	}

	servers_loaded = true;
	memset(&dns_servers, 0, sizeof(dns_servers));
	dns_servers.delete = dns_server_free;

	/* An explicit override helps on routers whose stub resolver only listens
	 * on localhost but does not answer TXT queries. */
	const char *override = getenv("TINC_DNS_SERVER");

	if(override && *override) {
		/* Accept both "1.2.3.4" and "1.2.3.4:5353", and IPv6 in brackets. */
		char *copy = xstrdup(override);
		char *host = copy;
		const char *port = "53";

		if(*host == '[') {
			char *bracket = strchr(host, ']');

			if(bracket) {
				*bracket = 0;
				host++;

				if(bracket[1] == ':') {
					port = bracket + 2;
				}
			}
		} else {
			char *colon = strrchr(host, ':');

			if(colon && !strchr(colon + 1, ':')) {
				*colon++ = 0;
				port = colon;
			}
		}

		dns_add_server(&dns_servers, host, port);
		free(copy);
	}

	FILE *f = fopen("/etc/resolv.conf", "r");

	if(f) {
		char line[1024];

		while(fgets(line, sizeof(line), f)) {
			char *p = line;
			p += strspn(p, " \t");

			if(*p == '#' || *p == ';') {
				continue;
			}

			if(!strncmp(p, "nameserver", 10) && strchr(" \t", p[10])) {
				p += 10;
				p += strspn(p, " \t");
				size_t len = strcspn(p, " \t\r\n");
				p[len] = 0;

				if(*p) {
					dns_add_server(&dns_servers, p, "53");
				}
			}
		}

		fclose(f);
	}

	/* Fall back to something sane if there is no resolver configured. */
	if(!dns_servers.head) {
		dns_add_server(&dns_servers, "127.0.0.1", "53");
		dns_add_server(&dns_servers, "9.9.9.9", "53");
	}
}

void dnstxt_prime(void) {
	load_dns_servers();
}

/* Non-blocking connect() helpers, so we can apply our own timeout. */

static bool wait_for(int fd, bool writing, int timeout_ms) {
	fd_set fds;
	FD_ZERO(&fds);
	FD_SET(fd, &fds);

	struct timeval tv = {
		.tv_sec = timeout_ms / 1000,
		.tv_usec = (timeout_ms % 1000) * 1000,
	};

	int r = select(fd + 1, writing ? NULL : &fds, writing ? &fds : NULL, NULL, &tv);

	if(r == 0) {
		errno = ETIMEDOUT;
	}

	return r > 0;
}

static int dns_connect(const sockaddr_t *sa, int type, bool *inprogress) {
	int fd = socket(sa->sa.sa_family, type, 0);

	if(fd < 0) {
		return -1;
	}

#ifdef FD_CLOEXEC
	fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif

#ifndef HAVE_WINDOWS
	int flags = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#else
	u_long nonblock = 1;
	ioctlsocket(fd, FIONBIO, &nonblock);
#endif

	if(!connect(fd, &sa->sa, SALEN(sa->sa))) {
		*inprogress = false;
		return fd;
	}

#ifndef HAVE_WINDOWS

	if(errno == EINPROGRESS || errno == EINTR) {
#else

	if(errno == WSAEWOULDBLOCK) {
#endif
		*inprogress = true;
		return fd;
	}

	closesocket(fd);
	return -1;
}

static bool dns_finish_connect(int fd) {
	int error = 0;
	socklen_t len = sizeof(error);

	if(getsockopt(fd, SOL_SOCKET, SO_ERROR, (void *)&error, &len) || error) {
		return false;
	}

	return true;
}

/*
  Encode a domain name as a sequence of labels.
*/
static bool dns_encode_name(const char *name, uint8_t *buf, size_t buflen, size_t *len) {
	size_t pos = 0;
	const char *p = name;

	if(!*name) {
		return false;
	}

	while(*p) {
		const char *dot = strchr(p, '.');
		size_t labellen = dot ? (size_t)(dot - p) : strlen(p);

		if(labellen > 63 || labellen == 0) {
			return false;
		}

		if(pos + labellen + 1 >= buflen) {
			return false;
		}

		buf[pos++] = (uint8_t) labellen;
		memcpy(buf + pos, p, labellen);
		pos += labellen;

		p += labellen;

		if(*p == '.') {
			p++;

			/* A trailing dot means "root", which terminates the name. */
			if(!*p) {
				break;
			}
		}
	}

	if(pos + 1 >= buflen) {
		return false;
	}

	buf[pos++] = 0;
	*len = pos;
	return true;
}

/* Build a query packet; returns the packet length or 0 on failure. */
static size_t dns_build_query(const char *name, uint8_t *packet, size_t buflen, uint16_t id) {
	if(buflen < 12 + 260) {
		return 0;
	}

	memset(packet, 0, buflen);
	packet[0] = id >> 8;
	packet[1] = id & 0xff;
	packet[2] = dns_header_rd[0];
	packet[3] = dns_header_rd[1];
	packet[4] = 0;
	packet[5] = 1;          /* QDCOUNT = 1 */

	size_t qlen = 0;

	if(!dns_encode_name(name, packet + 12, buflen - 12 - 4, &qlen)) {
		return 0;
	}

	size_t pos = 12 + qlen;
	packet[pos++] = 0;
	packet[pos++] = DNS_TYPE_TXT;
	packet[pos++] = 0;
	packet[pos++] = DNS_CLASS_IN;

	return pos;
}

/*
  Skip a (possibly compressed) domain name inside a packet.
  Returns the offset just past the name, or 0 on error.
*/
static uint32_t dns_skip_name(const uint8_t *packet, uint32_t len, uint32_t pos) {
	int hops = 0;

	for(;;) {
		if(pos >= len) {
			return 0;
		}

		uint8_t c = packet[pos];

		if(!c) {
			return pos + 1;
		}

		if((c & 0xc0) == 0xc0) {
			if(pos + 1 >= len || ++hops > 64) {
				return 0;
			}

			uint32_t target = ((c & 0x3f) << 8) | packet[pos + 1];

			/* We do not need the decompressed name, only its length. */
			uint32_t next = dns_skip_name(packet, len, target);

			if(!next) {
				return 0;
			}

			return pos + 2;
		}

		if(c & 0xc0) {
			return 0;
		}

		pos += 1 + c;
	}
}

/*
  Extract the TXT strings from a response.  The result is the concatenation of
  the character strings of all TXT records, with a newline between records.
  (Dig and most DNS providers split long records into several character
  strings; concatenating them directly is what a TXT record semantically is.)
*/
static char *dns_parse_response(const uint8_t *packet, size_t len, uint16_t id) {
	if(len < 12) {
		return NULL;
	}

	uint16_t rid = (packet[0] << 8) | packet[1];

	if(rid != id) {
		return NULL;
	}

	uint16_t flags = (packet[2] << 8) | packet[3];
	uint16_t rcode = flags & 0xf;

	if(rcode != 0) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "DNS TXT lookup failed: rcode %d", rcode);
		return NULL;
	}

	uint16_t qdcount = (packet[4] << 8) | packet[5];
	uint16_t ancount = (packet[6] << 8) | packet[7];

	if(!ancount) {
		return NULL;
	}

	uint32_t pos = 12;

	for(uint16_t i = 0; i < qdcount; i++) {
		uint32_t next = dns_skip_name(packet, len, pos);

		if(!next || next + 4 > len) {
			return NULL;
		}

		pos = next + 4;
	}

	size_t bufsize = 1024;
	size_t buflen = 0;
	char *buf = xmalloc(bufsize);
	buf[0] = 0;

	for(uint16_t i = 0; i < ancount; i++) {
		uint32_t next = dns_skip_name(packet, len, pos);

		if(!next || next + 10 > len) {
			free(buf);
			return NULL;
		}

		uint16_t type = (packet[next] << 8) | packet[next + 1];
		uint32_t rdlength = (packet[next + 8] << 8) | packet[next + 9];
		uint32_t rdpos = next + 10;

		if(rdpos + rdlength > len) {
			free(buf);
			return NULL;
		}

		pos = rdpos + rdlength;

		if(type != DNS_TYPE_TXT) {
			continue;
		}

		/*
		  Every character string becomes its own line.  There is no reliable
		  way to know whether a publisher split one value across several
		  strings or stored one "key = value" per string, and a line break is
		  harmless in both cases, so we always insert one between strings.
		*/
		uint32_t p = rdpos;
		uint32_t end = rdpos + rdlength;

		while(p < end) {
			uint8_t slen = packet[p++];

			if(p + slen > end) {
				free(buf);
				return NULL;
			}

			if(buflen) {
				if(buflen + 2 >= bufsize) {
					bufsize *= 2;
					buf = xrealloc(buf, bufsize);
				}

				buf[buflen++] = '\n';
				buf[buflen] = 0;
			}

			if(buflen + slen + 1 >= bufsize) {
				while(buflen + slen + 1 >= bufsize) {
					bufsize *= 2;
				}

				buf = xrealloc(buf, bufsize);
			}

			memcpy(buf + buflen, packet + p, slen);
			buflen += slen;
			buf[buflen] = 0;
			p += slen;
		}
	}

	if(!buflen) {
		free(buf);
		return NULL;
	}

	return buf;
}

/* Try one server over one transport.  Returns a malloc()ed answer or NULL. */
static char *dns_query_server(const dns_server_t *server, const char *name, int type, uint16_t id) {
	uint8_t query[512];
	size_t qlen = dns_build_query(name, query, sizeof(query), id);

	if(!qlen) {
		return NULL;
	}

	bool inprogress = false;
	int fd = dns_connect(&server->sa, type, &inprogress);

	if(fd < 0) {
		return NULL;
	}

	if(inprogress) {
		if(!wait_for(fd, true, DNS_TIMEOUT_MS) || !dns_finish_connect(fd)) {
			closesocket(fd);
			return NULL;
		}
	}

	char *result = NULL;

	if(type == SOCK_DGRAM) {
		if(send(fd, (const char *)query, qlen, 0) != (ssize_t) qlen) {
			goto done;
		}

		uint8_t answer[DNS_MAX_PACKET];

		for(;;) {
			if(!wait_for(fd, false, DNS_TIMEOUT_MS)) {
				goto done;
			}

			ssize_t r = recv(fd, (char *)answer, sizeof(answer), 0);

			if(r <= 0) {
				if(sockwouldblock(errno)) {
					continue;
				}

				goto done;
			}

			/* A truncated answer means the TXT record did not fit in the
			 * UDP payload; the caller will retry over TCP. */
			if(r >= 12 && (((answer[2] << 8) | answer[3]) & 0x0200)) {
				logger(DEBUG_CONNECTIONS, LOG_DEBUG, "DNS answer truncated, retrying over TCP");
				goto done;
			}

			result = dns_parse_response(answer, r, id);
			break;
		}
	} else {
		uint8_t framed[514];
		framed[0] = qlen >> 8;
		framed[1] = qlen & 0xff;
		memcpy(framed + 2, query, qlen);

		if(send(fd, (const char *)framed, qlen + 2, 0) != (ssize_t)(qlen + 2)) {
			goto done;
		}

		uint8_t answer[DNS_MAX_PACKET];
		size_t got = 0;
		size_t want = 2;

		while(got < want && got < sizeof(answer)) {
			if(!wait_for(fd, false, DNS_TIMEOUT_MS)) {
				goto done;
			}

			ssize_t r = recv(fd, (char *)answer + got, sizeof(answer) - got, 0);

			if(r <= 0) {
				if(sockwouldblock(errno)) {
					continue;
				}

				goto done;
			}

			got += r;

			if(got >= 2 && want == 2) {
				want = 2 + (((answer[0] << 8) | answer[1]));

				if(want > sizeof(answer)) {
					goto done;
				}
			}
		}

		if(got >= want) {
			result = dns_parse_response(answer + 2, want - 2, id);
		}
	}

done:
	closesocket(fd);
	return result;
}

char *dnstxt_lookup(const char *name, char **err) {
	if(err) {
		*err = NULL;
	}

	if(!name || !*name) {
		if(err) {
			xasprintf(err, "%s", "No domain name given");
		}

		return NULL;
	}

	load_dns_servers();

	/* Strip a trailing dot, and refuse anything that is not a plain name. */
	char *fqdn = xstrdup(name);

	size_t len = strlen(fqdn);

	if(len && fqdn[len - 1] == '.') {
		fqdn[--len] = 0;
	}

	if(!len || strspn(fqdn, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_") != len) {
		if(err) {
			xasprintf(err, "Invalid domain name `%s'", name);
		}

		free(fqdn);
		return NULL;
	}

	uint8_t random_bytes[2];
	randomize(random_bytes, sizeof(random_bytes));
	uint16_t id = (random_bytes[0] << 8) | random_bytes[1];

	char *result = NULL;

	for list_each(dns_server_t, s, &dns_servers) {
		result = dns_query_server(s, fqdn, SOCK_DGRAM, id);

		/* Whenever UDP fails for any reason (truncation, timeout, ...) retry
		 * over TCP before moving on to the next server: TXT records holding a
		 * peer list or a public key are almost always larger than 512 bytes. */
		if(!result) {
			result = dns_query_server(s, fqdn, SOCK_STREAM, id);
		}

		if(result) {
			break;
		}
	}

	if(!result && err) {
		xasprintf(err, "No TXT record found for %s", fqdn);
	}

	free(fqdn);
	return result;
}
