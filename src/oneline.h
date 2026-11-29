#ifndef TINC_ONELINE_H
#define TINC_ONELINE_H

/*
    oneline.h -- `tinc up`, a single command that brings a node online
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
    51 Franklin Street, Fifth Floor, Boston, MA 02111-1307 USA.
*/

#include "system.h"

/* Implements `tinc up [options] DISCOVERY-URL...`. */
extern int cmd_up(int argc, char *argv[]);

/* Implements `tinc down`, which stops the daemon and removes the interface. */
extern int cmd_down(int argc, char *argv[]);

/* Implements `tinc record`, which prints our own discovery record. */
extern int cmd_record(int argc, char *argv[]);

#endif // TINC_ONELINE_H
