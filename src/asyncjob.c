/*
    asyncjob.c -- run blocking work off the event loop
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

#ifndef HAVE_WINDOWS
#include <pthread.h>
#endif

#include "asyncjob.h"
#include "event.h"
#include "logger.h"
#include "xalloc.h"

struct async_job_t {
	void *(*work)(void *arg);
	void (*done)(void *arg);
	void *arg;
	struct async_job_t *next;
};

static bool initialised;

/*
  Without a wakeup channel a completion could only be noticed by polling, so
  async_run() degrades to running the job inline.  That is still correct, it
  just blocks the caller for as long as the work takes.
*/
static bool run_inline(void *(*work)(void *arg), void (*done)(void *arg), void *arg) {
	work(arg);

	if(done) {
		done(arg);
	}

	return true;
}

#ifndef HAVE_WINDOWS

static pthread_mutex_t completed_lock = PTHREAD_MUTEX_INITIALIZER;
static async_job_t *completed_head;
static async_job_t *completed_tail;
static int wakeup_pipe[2] = {-1, -1};
static io_t wakeup_io;

static void drain_wakeup(void) {
	char buf[64];

	while(read(wakeup_pipe[0], buf, sizeof buf) > 0) {
		/* keep draining */
	}
}

static void wake_event_loop(void) {
	const char byte = 1;
	ssize_t written = write(wakeup_pipe[1], &byte, 1);

	/* A full pipe already guarantees a wakeup, so a short write is fine. */
	(void)written;
}

static void wakeup_handler(void *data, int flags) {
	(void)data;
	(void)flags;

	drain_wakeup();

	pthread_mutex_lock(&completed_lock);
	async_job_t *job = completed_head;
	completed_head = NULL;
	completed_tail = NULL;
	pthread_mutex_unlock(&completed_lock);

	while(job) {
		async_job_t *next = job->next;

		if(job->done) {
			job->done(job->arg);
		}

		free(job);
		job = next;
	}
}

void async_init(void) {
	if(initialised) {
		return;
	}

	initialised = true;

	if(pipe(wakeup_pipe) != 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not create the async wakeup pipe: %s", strerror(errno));
		wakeup_pipe[0] = wakeup_pipe[1] = -1;
		return;
	}

#ifdef FD_CLOEXEC
	fcntl(wakeup_pipe[0], F_SETFD, FD_CLOEXEC);
	fcntl(wakeup_pipe[1], F_SETFD, FD_CLOEXEC);
#endif

	/* drain_wakeup() reads until the pipe is empty.  Without O_NONBLOCK that
	 * final read would block forever, because the write end stays open for the
	 * lifetime of the process — and it would block the event loop thread. */
	int flags = fcntl(wakeup_pipe[0], F_GETFL);

	if(flags >= 0) {
		fcntl(wakeup_pipe[0], F_SETFL, flags | O_NONBLOCK);
	}

	io_add(&wakeup_io, wakeup_handler, NULL, wakeup_pipe[0], IO_READ);
}

static void *worker(void *arg) {
	async_job_t *job = arg;

	job->work(job->arg);

	pthread_mutex_lock(&completed_lock);

	if(completed_tail) {
		completed_tail->next = job;
	} else {
		completed_head = job;
	}

	completed_tail = job;
	pthread_mutex_unlock(&completed_lock);

	wake_event_loop();
	return NULL;
}

async_job_t *async_run(void *(*work)(void *arg), void (*done)(void *arg), void *arg) {
	async_init();

	if(wakeup_pipe[1] < 0) {
		run_inline(work, done, arg);
		return NULL;
	}

	async_job_t *job = xzalloc(sizeof(*job));
	job->work = work;
	job->done = done;
	job->arg = arg;

	pthread_t thread;

	if(pthread_create(&thread, NULL, worker, job) != 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not start a background thread: %s", strerror(errno));
		free(job);
		run_inline(work, done, arg);
		return NULL;
	}

	pthread_detach(thread);
	return job;
}

#else // HAVE_WINDOWS

/*
  Windows is not a target for the discovery or Android work this module was
  written for, so it keeps the simple synchronous behaviour instead of growing
  an untested thread implementation.
*/
void async_init(void) {
	initialised = true;
}

async_job_t *async_run(void *(*work)(void *arg), void (*done)(void *arg), void *arg) {
	async_init();
	run_inline(work, done, arg);
	return NULL;
}

#endif
