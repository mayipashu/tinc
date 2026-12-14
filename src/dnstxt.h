#ifndef TINC_DNSTXT_H
#define TINC_DNSTXT_H

/*
    dnstxt.h -- minimal, portable DNS TXT record lookup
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

/*
 * Look up all TXT records for the given name and concatenate their contents in
 * the order the server returned them.  This deliberately does not use
 * res_query()/libresolv, which is missing on musl libc (OpenWrt, Alpine).
 *
 * On success a malloc()ed NUL terminated string is returned.  On failure NULL
 * is returned and, if err is not NULL, *err is set to a malloc()ed message.
 */
extern char *dnstxt_lookup(const char *name, char **err) ATTR_MALLOC;

/*
 * Load the resolver configuration ahead of time, on the caller's thread.
 *
 * dnstxt_lookup() runs on a worker thread (see asyncjob.h) and the server list
 * it uses is built once and then only read.  Calling this from the event loop
 * before any lookup starts keeps that initialisation single threaded.
 */
extern void dnstxt_prime(void);

#endif // TINC_DNSTXT_H
