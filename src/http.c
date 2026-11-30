/*
    http.c -- minimal HTTP(S) client used for peer discovery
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
 * A deliberately small HTTP/1.1 client: just enough to fetch a discovery
 * document.  We do not want to depend on libcurl, because that would make
 * cross-compiling tinc for routers (and the static builds) a lot harder.
 *
 * TLS is provided by OpenSSL, which tinc already links against, so https://
 * works without adding a dependency.  Certificates are verified by default;
 * set `DiscoveryTLSVerify = no' to disable that (for self-signed endpoints).
 */

#include "system.h"

#include "http.h"
#include "logger.h"
#include "netutl.h"
#include "utils.h"
#include "xalloc.h"

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#endif

#define HTTP_TIMEOUT_MS 8000
#define HTTP_MAX_HEADER 16384

#ifndef HAVE_STRCASESTR
/* Not in MinGW's string.h; a small case-insensitive strstr replacement. */
static char *strcasestr(const char *haystack, const char *needle) {
	size_t nlen = strlen(needle);

	if(!nlen) {
		return (char *)haystack;
	}

	for(; *haystack; haystack++) {
		if(!strncasecmp(haystack, needle, nlen)) {
			return (char *)haystack;
		}
	}

	return NULL;
}
#endif

bool http_verify_peer = true;

void http_response_free(http_response_t *response) {
	if(!response) {
		return;
	}

	free(response->body);
	free(response->location);
	free(response->etag);
	free(response->last_modified);
	free(response->content_type);
	memset(response, 0, sizeof(*response));
}

typedef struct http_url_t {
	bool tls;
	char *host;             /* hostname (IPv6 without brackets) */
	char *port;
	char *path;             /* path including query, starts with '/' */
} http_url_t;

static void http_url_free(http_url_t *url) {
	free(url->host);
	free(url->port);
	free(url->path);
	memset(url, 0, sizeof(*url));
}

static bool http_url_parse(const char *url, http_url_t *result, char **err) {
	memset(result, 0, sizeof(*result));

	if(!strncasecmp(url, "https://", 8)) {
		result->tls = true;
		url += 8;
	} else if(!strncasecmp(url, "http://", 7)) {
		result->tls = false;
		url += 7;
	} else {
		if(err) {
			xasprintf(err, "Unsupported URL scheme in `%s'", url);
		}

		return false;
	}

	const char *slash = strchr(url, '/');
	const char *query = strchr(url, '?');
	const char *end;

	if(slash && query) {
		end = slash < query ? slash : query;
	} else if(slash || query) {
		end = slash ? slash : query;
	} else {
		end = url + strlen(url);
	}

	char *authority = xstrndup(url, (size_t)(end - url));

	if(!*authority) {
		free(authority);

		if(err) {
			xasprintf(err, "No host name in URL");
		}

		return false;
	}

	char *hostpart = authority;

	if(*hostpart == '[') {
		char *bracket = strchr(hostpart, ']');

		if(!bracket) {
			free(authority);

			if(err) {
				xasprintf(err, "Malformed IPv6 address in URL");
			}

			return false;
		}

		*bracket = 0;
		result->host = xstrdup(hostpart + 1);

		if(bracket[1] == ':') {
			result->port = xstrdup(bracket + 2);
		}
	} else {
		char *colon = strrchr(hostpart, ':');

		if(colon && !strchr(colon + 1, '/')) {
			*colon = 0;
			result->port = xstrdup(colon + 1);
		}

		result->host = xstrdup(hostpart);
	}

	free(authority);

	if(!result->port || !*result->port) {
		free(result->port);
		result->port = xstrdup(result->tls ? "443" : "80");
	}

	if(end != url + strlen(url)) {
		if(*end == '/') {
			result->path = xstrdup(end);
		} else {
			xasprintf(&result->path, "/%s", end);
		}
	} else {
		result->path = xstrdup("/");
	}

	if(!*result->host) {
		http_url_free(result);

		if(err) {
			xasprintf(err, "No host name in URL");
		}

		return false;
	}

	return true;
}

/* Resolve a possibly relative redirect target against the request URL. */
static char *http_resolve_url(const char *base, const char *location) {
	if(!strncasecmp(location, "http://", 7) || !strncasecmp(location, "https://", 8)) {
		return xstrdup(location);
	}

	/* Split the base into "scheme://authority" and a path. */
	const char *scheme_end = strstr(base, "://");

	if(!scheme_end) {
		return NULL;
	}

	const char *authority_start = scheme_end + 3;
	const char *path_start = strchr(authority_start, '/');
	size_t authority_len = path_start ? (size_t)(path_start - base) : strlen(base);
	char *authority = xstrndup(base, authority_len);
	const char *basepath = path_start ? path_start : "";

	char *result = NULL;

	if(!*location) {
		xasprintf(&result, "%s%s", authority, basepath);
	} else if(*location == '/') {
		xasprintf(&result, "%s%s", authority, location);
	} else if(*location == '?') {
		xasprintf(&result, "%s%s%s", authority, basepath, location);
	} else if(*location == '#') {
		xasprintf(&result, "%s%s", authority, basepath);
	} else {
		/* Relative to the directory of the base path. */
		const char *slash = strrchr(basepath, '/');
		size_t dirlen = slash ? (size_t)(slash - basepath) + 1 : 1;
		xasprintf(&result, "%s%.*s%s", authority, (int) dirlen, dirlen ? basepath : "/", location);
	}

	free(authority);
	return result;
}

static bool http_wait(int fd, bool writing, int timeout_ms) {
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

static int http_connect(const http_url_t *url) {
	struct addrinfo *ai = str2addrinfo(url->host, url->port, SOCK_STREAM);

	if(!ai) {
		return -1;
	}

	int fd = -1;

	for(struct addrinfo *aip = ai; aip; aip = aip->ai_next) {
		fd = socket(aip->ai_family, SOCK_STREAM, IPPROTO_TCP);

		if(fd < 0) {
			continue;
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

		if(!connect(fd, aip->ai_addr, aip->ai_addrlen)) {
			break;
		}

#ifndef HAVE_WINDOWS
		bool inprogress = errno == EINPROGRESS || errno == EINTR;
#else
		bool inprogress = errno == WSAEWOULDBLOCK;
#endif

		if(inprogress && http_wait(fd, true, HTTP_TIMEOUT_MS)) {
			int error = 0;
			socklen_t len = sizeof(error);

			if(!getsockopt(fd, SOL_SOCKET, SO_ERROR, (void *)&error, &len) && !error) {
				break;
			}
		}

		closesocket(fd);
		fd = -1;
	}

	freeaddrinfo(ai);
	return fd;
}

struct http_conn_t {
	int fd;
#ifdef HAVE_OPENSSL
	SSL_CTX *ctx;
	SSL *ssl;
#endif
};

static void http_conn_close(struct http_conn_t *conn) {
#ifdef HAVE_OPENSSL

	if(conn->ssl) {
		SSL_shutdown(conn->ssl);
		SSL_free(conn->ssl);
		conn->ssl = NULL;
	}

	if(conn->ctx) {
		SSL_CTX_free(conn->ctx);
		conn->ctx = NULL;
	}

#endif

	if(conn->fd >= 0) {
		closesocket(conn->fd);
		conn->fd = -1;
	}
}

static bool http_conn_open(struct http_conn_t *conn, const http_url_t *url, char **err) {
	conn->fd = http_connect(url);

	if(conn->fd < 0) {
		if(err) {
			xasprintf(err, "Could not connect to %s port %s: %s", url->host, url->port, sockstrerror(sockerrno));
		}

		return false;
	}

#ifdef HAVE_OPENSSL

	if(!url->tls) {
		return true;
	}

	conn->ctx = SSL_CTX_new(TLS_client_method());

	if(!conn->ctx) {
		if(err) {
			xasprintf(err, "Could not create TLS context");
		}

		return false;
	}

	SSL_CTX_set_min_proto_version(conn->ctx, TLS1_2_VERSION);

	if(http_verify_peer) {
		SSL_CTX_set_verify(conn->ctx, SSL_VERIFY_PEER, NULL);

		if(!SSL_CTX_set_default_verify_paths(conn->ctx)) {
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "Could not load the default CA bundle, TLS verification may fail");
		}

		/* Also look at the usual places, in case OpenSSL's default is empty. */
		SSL_CTX_load_verify_locations(conn->ctx, "/etc/ssl/certs/ca-certificates.crt", NULL);
		SSL_CTX_load_verify_locations(conn->ctx, "/etc/ssl/cert.pem", NULL);
		SSL_CTX_load_verify_locations(conn->ctx, "/etc/pki/tls/certs/ca-bundle.crt", NULL);
	} else {
		SSL_CTX_set_verify(conn->ctx, SSL_VERIFY_NONE, NULL);
	}

	conn->ssl = SSL_new(conn->ctx);

	if(!conn->ssl) {
		if(err) {
			xasprintf(err, "Could not create TLS connection");
		}

		return false;
	}

	SSL_set_fd(conn->ssl, conn->fd);

	if(http_verify_peer) {
		SSL_set_tlsext_host_name(conn->ssl, url->host);
		SSL_set1_host(conn->ssl, url->host);
	}

	int r;

	while((r = SSL_connect(conn->ssl)) != 1) {
		int e = SSL_get_error(conn->ssl, r);

		if(e == SSL_ERROR_WANT_READ) {
			if(!http_wait(conn->fd, false, HTTP_TIMEOUT_MS)) {
				break;
			}
		} else if(e == SSL_ERROR_WANT_WRITE) {
			if(!http_wait(conn->fd, true, HTTP_TIMEOUT_MS)) {
				break;
			}
		} else {
			if(err) {
				unsigned long errcode = ERR_get_error();
				char buf[256] = "handshake failed";

				if(errcode) {
					ERR_error_string_n(errcode, buf, sizeof(buf));
				} else if(http_verify_peer) {
					snprintf(buf, sizeof(buf), "%s", "certificate verification failed");
				}

				xasprintf(err, "TLS handshake with %s failed: %s", url->host, buf);
			}

			return false;
		}
	}

	if(r != 1) {
		if(err) {
			xasprintf(err, "TLS handshake with %s timed out", url->host);
		}

		return false;
	}

	if(http_verify_peer) {
		long result = SSL_get_verify_result(conn->ssl);

		if(result != X509_V_OK) {
			if(err) {
				xasprintf(err, "TLS certificate of %s is not trusted: %s", url->host, X509_verify_cert_error_string(result));
			}

			return false;
		}
	}

#else

	if(url->tls) {
		if(err) {
			xasprintf(err, "This build of tinc has no TLS support, use http:// instead");
		}

		return false;
	}

#endif

	return true;
}

static bool http_conn_write(struct http_conn_t *conn, const char *buf, size_t len) {
	size_t done = 0;

	while(done < len) {
#ifdef HAVE_OPENSSL

		if(conn->ssl) {
			int r = SSL_write(conn->ssl, buf + done, (int)(len - done));

			if(r <= 0) {
				int e = SSL_get_error(conn->ssl, r);

				if(e == SSL_ERROR_WANT_READ) {
					if(!http_wait(conn->fd, false, HTTP_TIMEOUT_MS)) {
						return false;
					}

					continue;
				} else if(e == SSL_ERROR_WANT_WRITE) {
					if(!http_wait(conn->fd, true, HTTP_TIMEOUT_MS)) {
						return false;
					}

					continue;
				}

				return false;
			}

			done += (size_t) r;
			continue;
		}

#endif

		if(!http_wait(conn->fd, true, HTTP_TIMEOUT_MS)) {
			return false;
		}

		ssize_t r = send(conn->fd, buf + done, len - done, 0);

		if(r <= 0) {
			if(sockwouldblock(errno)) {
				continue;
			}

			return false;
		}

		done += (size_t) r;
	}

	return true;
}

static ssize_t http_conn_read(struct http_conn_t *conn, char *buf, size_t len) {
	for(;;) {
#ifdef HAVE_OPENSSL

		if(conn->ssl) {
			int r = SSL_read(conn->ssl, buf, (int) len);

			if(r > 0) {
				return r;
			}

			int e = SSL_get_error(conn->ssl, r);

			if(e == SSL_ERROR_WANT_READ) {
				if(!http_wait(conn->fd, false, HTTP_TIMEOUT_MS)) {
					return -1;
				}

				continue;
			} else if(e == SSL_ERROR_WANT_WRITE) {
				if(!http_wait(conn->fd, true, HTTP_TIMEOUT_MS)) {
					return -1;
				}

				continue;
			} else if(e == SSL_ERROR_ZERO_RETURN) {
				return 0;
			}

			return -1;
		}

#endif

		if(!http_wait(conn->fd, false, HTTP_TIMEOUT_MS)) {
			return -1;
		}

		ssize_t r = recv(conn->fd, buf, len, 0);

		if(r < 0 && sockwouldblock(errno)) {
			continue;
		}

		return r;
	}
}

/* Growable byte buffer. */

typedef struct http_buf_t {
	char *data;
	size_t len;
	size_t size;
} http_buf_t;

static void http_buf_add(http_buf_t *buf, const char *data, size_t len) {
	if(buf->len + len + 1 > buf->size) {
		size_t size = buf->size ? buf->size : 4096;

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

static void http_buf_free(http_buf_t *buf) {
	free(buf->data);
	memset(buf, 0, sizeof(*buf));
}

/* Case insensitive substring search that tolerates the header not being complete. */
static const char *http_find_header(const char *headers, const char *name) {
	size_t namelen = strlen(name);
	const char *p = headers;

	while((p = strchr(p, '\n'))) {
		p++;

		if(!strncasecmp(p, name, namelen) && p[namelen] == ':') {
			const char *value = p + namelen + 1;

			while(*value == ' ' || *value == '\t') {
				value++;
			}

			return value;
		}
	}

	return NULL;
}

static char *http_header_value(const char *headers, const char *name) {
	const char *value = http_find_header(headers, name);

	if(!value) {
		return NULL;
	}

	size_t len = strcspn(value, "\r\n");

	while(len && (value[len - 1] == ' ' || value[len - 1] == '\t')) {
		len--;
	}

	return xstrndup(value, len);
}

static bool http_decode_chunked(http_buf_t *raw, http_buf_t *out) {
	size_t pos = 0;

	while(pos < raw->len) {
		/* Parse the chunk size line. */
		size_t eol = pos;

		while(eol < raw->len && raw->data[eol] != '\n') {
			eol++;
		}

		if(eol >= raw->len) {
			return false;
		}

		char sizestr[32];
		size_t sizelen = eol - pos;

		while(sizelen && (raw->data[pos + sizelen - 1] == '\r' || raw->data[pos + sizelen - 1] == ' ')) {
			sizelen--;
		}

		if(!sizelen || sizelen >= sizeof(sizestr)) {
			return false;
		}

		memcpy(sizestr, raw->data + pos, sizelen);
		sizestr[sizelen] = 0;

		char *endptr = NULL;
		unsigned long chunk = strtoul(sizestr, &endptr, 16);

		if(endptr == sizestr) {
			return false;
		}

		pos = eol + 1;

		if(!chunk) {
			return true;
		}

		if(pos + chunk > raw->len) {
			return false;
		}

		http_buf_add(out, raw->data + pos, chunk);
		pos += chunk;

		while(pos < raw->len && (raw->data[pos] == '\r' || raw->data[pos] == '\n')) {
			pos++;

			if(raw->data[pos - 1] == '\n') {
				break;
			}
		}
	}

	return true;
}

/*
  Issue a single GET request (no redirect following here, that is done by the
  caller).  Returns true if an HTTP response was received.
*/
static bool http_request(const char *url, const char *etag, const char *last_modified,
                         http_response_t *response, char **err) {
	http_url_t parsed;

	if(!http_url_parse(url, &parsed, err)) {
		return false;
	}

	struct http_conn_t conn = {
		.fd = -1
	};

	bool ok = false;
	http_buf_t raw = {0};

	if(!http_conn_open(&conn, &parsed, err)) {
		goto done;
	}

	char *request = NULL;
	size_t requestlen = 0;

	char *hostheader;

	if(strchr(parsed.host, ':')) {
		xasprintf(&hostheader, "[%s]", parsed.host);
	} else {
		hostheader = xstrdup(parsed.host);
	}

	const char *defaultport = parsed.tls ? "443" : "80";

	if(strcmp(parsed.port, defaultport)) {
		char *withport = NULL;
		xasprintf(&withport, "%s:%s", hostheader, parsed.port);
		free(hostheader);
		hostheader = withport;
	}

	requestlen = 2048 + (etag ? strlen(etag) : 0) + (last_modified ? strlen(last_modified) : 0);
	request = xmalloc(requestlen);

	int n = snprintf(request, requestlen,
	                 "GET %s HTTP/1.1\r\n"
	                 "Host: %s\r\n"
	                 "User-Agent: tinc-discovery/1.0\r\n"
	                 "Accept: text/plain, */*\r\n"
	                 "Accept-Encoding: identity\r\n"
	                 "Connection: close\r\n",
	                 parsed.path, hostheader);

	if(etag && *etag) {
		n += snprintf(request + n, requestlen - n, "If-None-Match: %s\r\n", etag);
	}

	if(last_modified && *last_modified) {
		n += snprintf(request + n, requestlen - n, "If-Modified-Since: %s\r\n", last_modified);
	}

	n += snprintf(request + n, requestlen - n, "\r\n");

	if(!http_conn_write(&conn, request, n)) {
		if(err) {
			xasprintf(err, "Could not send request to %s: %s", parsed.host, sockstrerror(sockerrno));
		}

		free(request);
		free(hostheader);
		goto done;
	}

	free(request);
	free(hostheader);

	/* Read the whole response. */
	char buf[4096];

	for(;;) {
		ssize_t r = http_conn_read(&conn, buf, sizeof(buf));

		if(r < 0) {
			if(err) {
				xasprintf(err, "Error reading from %s: %s", parsed.host, sockstrerror(sockerrno));
			}

			goto done;
		}

		if(r == 0) {
			break;
		}

		http_buf_add(&raw, buf, (size_t) r);

		if(raw.len > HTTP_MAX_BODY + HTTP_MAX_HEADER) {
			if(err) {
				xasprintf(err, "Response from %s is too large", parsed.host);
			}

			goto done;
		}
	}

	if(!raw.len) {
		if(err) {
			xasprintf(err, "Empty response from %s", parsed.host);
		}

		goto done;
	}

	/* Split off the headers. */
	char *headerend = strstr(raw.data, "\r\n\r\n");
	size_t seplen = 4;

	if(!headerend) {
		headerend = strstr(raw.data, "\n\n");
		seplen = 2;
	}

	if(!headerend) {
		if(err) {
			xasprintf(err, "Malformed HTTP response from %s", parsed.host);
		}

		goto done;
	}

	*headerend = 0;
	char *headers = raw.data;
	char *body = headerend + seplen;
	size_t bodylen = raw.len - (size_t)(body - raw.data);

	if(sscanf(headers, "HTTP/%*d.%*d %d", &response->status) != 1) {
		if(err) {
			xasprintf(err, "Malformed HTTP status line from %s", parsed.host);
		}

		goto done;
	}

	response->etag = http_header_value(headers, "ETag");
	response->last_modified = http_header_value(headers, "Last-Modified");
	response->content_type = http_header_value(headers, "Content-Type");

	char *location = http_header_value(headers, "Location");

	if(location) {
		response->location = http_resolve_url(url, location);
		free(location);
	}

	/* Handle Transfer-Encoding and Content-Length. */
	char *encoding = http_header_value(headers, "Transfer-Encoding");
	http_buf_t decoded = {0};

	if(encoding && strcasestr(encoding, "chunked")) {
		if(!http_decode_chunked(&(http_buf_t) {
		.data = body, .len = bodylen, .size = bodylen
		}, &decoded)) {
			free(encoding);

			if(err) {
				xasprintf(err, "Malformed chunked response from %s", parsed.host);
			}

			http_buf_free(&decoded);
			goto done;
		}

		response->body = decoded.data ? decoded.data : xstrdup("");
		response->bodylen = decoded.len;
	} else {
		response->body = xstrndup(body, bodylen);
		response->bodylen = bodylen;
	}

	free(encoding);
	ok = true;

done:
	http_buf_free(&raw);
	http_conn_close(&conn);
	http_url_free(&parsed);
	return ok;
}

bool http_get(const char *url, const char *etag, const char *last_modified,
              http_response_t *response, char **err) {
	memset(response, 0, sizeof(*response));

	if(err) {
		*err = NULL;
	}

	char *current = xstrdup(url);

	for(int redirects = 0; redirects <= HTTP_MAX_REDIRECTS; redirects++) {
		if(!http_request(current, etag, last_modified, response, err)) {
			if(response->status) {
				/* We got an HTTP error but failed to read the body; that
				 * is still a usable response for our purposes. */
				free(current);
				return true;
			}

			http_response_free(response);
			free(current);
			return false;
		}

		if(response->status < 300 || response->status >= 400) {
			free(current);
			return true;
		}

		if(!response->location) {
			free(current);
			return true;
		}

		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Following redirect from %s to %s", current, response->location);

		free(current);
		current = response->location;
		response->location = NULL;
	}

	if(err) {
		xasprintf(err, "Too many redirects while fetching %s", url);
	}

	http_response_free(response);
	free(current);
	return false;
}
