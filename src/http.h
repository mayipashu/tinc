#ifndef TINC_HTTP_H
#define TINC_HTTP_H

/*
    http.h -- minimal HTTP(S) client used for peer discovery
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

#define HTTP_MAX_BODY 65536
#define HTTP_MAX_REDIRECTS 5

typedef struct http_response_t {
	int status;
	char *body;
	size_t bodylen;
	char *location;         /* resolved absolute URL, or NULL */
	char *etag;
	char *last_modified;
	char *content_type;
} http_response_t;

extern void http_response_free(http_response_t *response);

/*
  Perform a GET request.  When etag/last_modified are given, they are sent as
  conditional request headers; a 304 response is then possible.

  Returns true when an HTTP response was obtained (even a 4xx/5xx one), false on
  transport level failures.  On failure *err is set to a malloc()ed message.
*/
extern bool http_get(const char *url, const char *etag, const char *last_modified,
                     http_response_t *response, char **err) ATTR_WARN_UNUSED;

/* Whether to verify TLS certificates (default true). */
extern bool http_verify_peer;

#endif // TINC_HTTP_H
