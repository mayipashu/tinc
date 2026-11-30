#ifndef TINC_ADVERTISE_H
#define TINC_ADVERTISE_H

/*
    advertise.h -- advertise this host's own network prefixes to the net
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

/*
  Route advertisement.

  Writing a Subnet line in hosts/<name> advertises a prefix, but it has to be
  maintained by hand and it cannot follow an address that the operating system
  assigned.  With AdvertiseRoutes enabled, tincd reads the prefixes its own
  interfaces actually have and advertises them as ordinary subnets, so every
  other node in the network learns them through ADD_SUBNET and can install a
  route back:

      A has 1.1.1.1/32 on eth0
      A advertises 1.1.1.1/32
      B and C receive it, run subnet-up, and can reach 1.1.1.1 over the VPN

  The set is rescanned periodically and after a reload, so a prefix that
  disappears is withdrawn with DEL_SUBNET instead of lingering.
*/

extern bool advertise_routes;
extern char *advertise_interface;
extern int advertise_interval;

extern void advertise_init(void);
extern void advertise_exit(void);
extern void advertise_rescan(void);
extern void advertise_forget_all(void);

#endif
