#ifndef TINC_ASYNCJOB_H
#define TINC_ASYNCJOB_H

/*
    asyncjob.h -- run blocking work off the event loop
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
 * Some things tinc has to do are inherently blocking: getaddrinfo() can wait
 * for a slow resolver, and a peer discovery fetch performs a full DNS query or
 * TLS handshake.  Doing that on the event loop stalls the data plane — on
 * Android a stalled loop means dropped packets and frozen pings.
 *
 * This module runs one such callable on a short-lived detached thread and
 * delivers its completion back to the event loop through a pipe.
 *
 * Rules for the two callbacks:
 *
 *   work(arg)  runs on the worker thread.  It may only touch arg and its own
 *              locals: no shared state, no logger(), no splay trees, no
 *              config_tree.  Blocking calls are fine, that is the point.
 *
 *   done(arg)  runs on the event loop thread after work() returned, and is
 *              where results are published to the rest of tinc.
 *
 * There is no cancellation: a job that is no longer interesting must be
 * recognised inside done() (for example by checking a generation counter) and
 * cleaned up there.  work() always runs to completion.
 */

typedef struct async_job_t async_job_t;

/* Initialise the completion channel. Idempotent; called automatically. */
extern void async_init(void);

/*
 * Start a job. Returns a handle, or NULL when no thread could be started or
 * the wakeup channel is unavailable — in that case work() and done() have
 * already run synchronously, so callers must tolerate done() running before
 * async_run() returns.  The handle is informational only and must not be
 * dereferenced.
 */
extern async_job_t *async_run(void *(*work)(void *arg), void (*done)(void *arg), void *arg);

#endif
