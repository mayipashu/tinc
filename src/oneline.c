/*
    oneline.c -- `tinc up`, a single command that brings a node online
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

/*
 * The whole point of this file is to make tinc usable in one line:
 *
 *     tinc up --name pi --ip 10.42.0.2/24 --switch txt://vpn.example.com
 *
 * It creates the configuration directory, generates the keys, writes a
 * tinc.conf with L2 (switch) mode and a tinc-up script that bridges the tap
 * interface into br-lan, then starts tincd.  Every step is idempotent, so
 * running the same command again just restarts/reuses the existing node.
 */

#include "system.h"

#include "conf.h"
#include "discovery.h"
#include "dnstxt.h"
#include "ecdsagen.h"
#include "fs.h"
#include "http.h"
#include "ifconfig.h"
#include "logger.h"
#include "names.h"
#include "netutl.h"
#include "oneline.h"
#include "profile.h"
#include "rsagen.h"
#include "subnet.h"
#include "tincctl.h"
#include "utils.h"
#include "version.h"
#include "xalloc.h"

#ifndef HAVE_WINDOWS

static int run(const char *const argv[]) {
	pid_t pid = fork();

	if(pid < 0) {
		fprintf(stderr, "Could not fork: %s\n", strerror(errno));
		return -1;
	}

	if(!pid) {
		execvp(argv[0], (char *const *)argv);
		fprintf(stderr, "Could not execute %s: %s\n", argv[0], strerror(errno));
		_exit(127);
	}

	int status = 0;

	if(waitpid(pid, &status, 0) != pid) {
		return -1;
	}

	if(!WIFEXITED(status)) {
		return -1;
	}

	return WEXITSTATUS(status);
}

static bool command_exists(const char *command) {
	const char *path = getenv("PATH");

	if(!path) {
		path = "/usr/sbin:/usr/bin:/sbin:/bin";
	}

	char *copy = xstrdup(path);
	char *saveptr = NULL;

	for(char *dir = strtok_r(copy, ":", &saveptr); dir; dir = strtok_r(NULL, ":", &saveptr)) {
		char fname[PATH_MAX];
		snprintf(fname, sizeof(fname), "%s/%s", dir, command);

		if(!access(fname, X_OK)) {
			free(copy);
			return true;
		}
	}

	free(copy);
	return false;
}

/*
  Generate the tinc-up script for L2 (switch) mode.  In switch mode tinc gives
  us a tap interface; the simplest way to make it useful is to put it into the
  LAN bridge, which makes every tinc node look like a machine on the same LAN.
*/
bool oneline_write_tinc_up(const up_options_t *opts) {
	char filename[PATH_MAX];
	snprintf(filename, sizeof(filename), "%s" SLASH "tinc-up", confbase);

	FILE *f = fopenmask(filename, "w", 0755);

	if(!f) {
		fprintf(stderr, "Could not create %s: %s\n", filename, strerror(errno));
		return false;
	}

	ifconfig_header(f);

	if(opts->ipv4 && *opts->ipv4) {
		char addr[MAXNETSTR];
		snprintf(addr, sizeof(addr), "%s/%s", opts->ipv4, opts->prefix ? opts->prefix : "24");
		ifconfig_address(f, addr);
	}

	if(opts->bridge && *opts->bridge) {
		if(command_exists("brctl")) {
			/* OpenWrt with the legacy bridge tools. */
			fprintf(f, "brctl addif %s \"$INTERFACE\" 2>/dev/null || true\n", opts->bridge);
		} else {
			/* iproute2: ip link set dev tap0 master br-lan */
			fprintf(f, "ip link set dev \"$INTERFACE\" master %s 2>/dev/null || true\n", opts->bridge);
		}
	}

	ifconfig_footer(f);
	fclose(f);
	return true;
}

bool oneline_write_tinc_down(const up_options_t *opts) {
	(void)opts;
	char filename[PATH_MAX];
	snprintf(filename, sizeof(filename), "%s" SLASH "tinc-down", confbase);

	FILE *f = fopenmask(filename, "w", 0755);

	if(!f) {
		return false;
	}

	fprintf(f, "#!/bin/sh\n");
	fprintf(f, "ip link set dev \"$INTERFACE\" nomaster 2>/dev/null || true\n");
	fprintf(f, "ip link set dev \"$INTERFACE\" down 2>/dev/null || true\n");
	fclose(f);
	return true;
}

/* Create the key pair and write it into hosts/<name>, if not present yet. */
bool oneline_ensure_keys_ex(const char *name, const char *directive_prefix) {
	char pubfile[PATH_MAX];
	snprintf(pubfile, sizeof(pubfile), "%s" SLASH "hosts" SLASH "%s", confbase, name);

	/* If the host file already contains a public key we are done. */
	FILE *fp = fopen(pubfile, "r");
	bool have_key = false;

	if(fp) {
		char line[512];

		while(fgets(line, sizeof(line), fp)) {
			if(!strncmp(line, "Ed25519PublicKey", 16)) {
				have_key = true;
				break;
			}
		}

		fclose(fp);
	}

	char privfile[PATH_MAX];
	snprintf(privfile, sizeof(privfile), "%s" SLASH "ed25519_key.priv", confbase);

	/* The private key may already exist even if the host file was lost. */
	if(!have_key && !access(privfile, R_OK)) {
		fp = fopen(privfile, "r");
		ecdsa_t *key = fp ? ecdsa_read_pem_private_key(fp) : NULL;

		if(fp) {
			fclose(fp);
		}

		if(key) {
			char *b64 = ecdsa_get_base64_public_key(key);
			FILE *out = fopen(pubfile, "a");

			if(out && b64) {
				fprintf(out, "%sEd25519PublicKey = %s\n", directive_prefix, b64);
				have_key = true;
			}

			if(out) {
				fclose(out);
			}

			free(b64);
			ecdsa_free(key);
		}
	}

	if(have_key) {
		return true;
	}

	fprintf(stderr, "Generating Ed25519 key pair...\n");
	ecdsa_t *key = ecdsa_generate();

	if(!key) {
		return false;
	}

	fp = fopenmask(privfile, "w", 0600);

	if(!fp || !ecdsa_write_pem_private_key(key, fp)) {
		fprintf(stderr, "Could not write %s: %s\n", privfile, strerror(errno));

		if(fp) {
			fclose(fp);
		}

		ecdsa_free(key);
		return false;
	}

	fclose(fp);

	FILE *out = fopen(pubfile, "w");

	if(!out) {
		fprintf(stderr, "Could not write %s: %s\n", pubfile, strerror(errno));
		ecdsa_free(key);
		return false;
	}

	fprintf(out, "%sName = %s\n", directive_prefix, name);

	char *b64 = ecdsa_get_base64_public_key(key);

	if(b64) {
		fprintf(out, "Ed25519PublicKey = %s\n", b64);
	}

	free(b64);
	fclose(out);
	ecdsa_free(key);

#ifndef DISABLE_LEGACY
	/* A legacy RSA key keeps tinc 1.0 peers working.  Failure is not fatal. */
	rsa_t *rsa = rsa_generate(2048, 0x10001);

	if(rsa) {
		char rsafile[PATH_MAX];
		snprintf(rsafile, sizeof(rsafile), "%s" SLASH "rsa_key.priv", confbase);
		FILE *rf = fopenmask(rsafile, "w", 0600);

		if(rf) {
			if(!rsa_write_pem_private_key(rsa, rf)) {
				fprintf(stderr, "Warning: could not write the legacy RSA key\n");
			}

			fclose(rf);

			out = fopen(pubfile, "a");

			if(out) {
				if(!rsa_write_pem_public_key(rsa, out)) {
					fprintf(stderr, "Warning: could not write the legacy RSA public key\n");
				}

				fclose(out);
			}
		}

		rsa_free(rsa);
	}

#endif

	return true;
}

bool oneline_write_config(const up_options_t *opts, const char *port,
                          int discovery_interval, bool tls_verify, bool set_tls_verify) {
	char filename[PATH_MAX];
	snprintf(filename, sizeof(filename), "%s" SLASH "tinc.conf", confbase);

	/*
	  Preserve an existing configuration, but rewrite the parts this command
	  owns (Name, Mode, interface and the Discovery list).
	*/
	char *kept = NULL;

	FILE *fp = fopen(filename, "r");

	if(fp) {
		char chunk[4096];
		size_t r;
		char *buf = NULL;
		size_t len = 0, size = 0;

		while((r = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
			if(len + r + 1 > size) {
				size = (len + r + 1) * 2;
				buf = xrealloc(buf, size);
			}

			memcpy(buf + len, chunk, r);
			len += r;
			buf[len] = 0;
		}

		fclose(fp);

		if(buf) {
			char *saveptr = NULL;
			size_t outlen = 0, outsize = len + 1;
			char *out = xmalloc(outsize);
			out[0] = 0;

			for(char *line = strtok_r(buf, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
				if(!strncasecmp(line, "Name", 4) || !strncasecmp(line, "Mode", 4)
				                || !strncasecmp(line, "Interface", 9) || !strncasecmp(line, "DeviceType", 10)
				                || !strncasecmp(line, "Discovery", 9) || !strncasecmp(line, "AutoConnect", 11)
				                || !strncasecmp(line, "InterfaceAddress", 16) || !strncasecmp(line, "Bridge", 6)
				                || !strncasecmp(line, "RouteSubnets", 12) || !strncasecmp(line, "TCPOnly", 7)
				                || !strncasecmp(line, "Port", 4) || !strncasecmp(line, "NetworkSecret", 13)
				                || !strncasecmp(line, "AdvertiseRoutes", 15) || !strncasecmp(line, "AdvertiseInterface", 18)
				                || !strncasecmp(line, "AdvertiseInterval", 17) || !strncasecmp(line, "PingInterval", 12)
				                || !strncasecmp(line, "MaxTimeout", 10) || !strncasecmp(line, "MTU", 3)
				                || !strncasecmp(line, "MACAddress", 10) || !strncasecmp(line, "Address", 7)) {
					continue;
				}

				size_t linelen = strlen(line);

				if(outlen + linelen + 2 > outsize) {
					outsize = (outlen + linelen + 2) * 2;
					out = xrealloc(out, outsize);
				}

				memcpy(out + outlen, line, linelen);
				outlen += linelen;
				out[outlen++] = '\n';
				out[outlen] = 0;
			}

			kept = out;
			free(buf);
		}
	}

	FILE *f = fopen(filename, "w");

	if(!f) {
		fprintf(stderr, "Could not create %s: %s\n", filename, strerror(errno));
		free(kept);
		return false;
	}

	if(kept && *kept) {
		fputs(kept, f);
	}

	fprintf(f, "Name = %s\n", opts->name);
	fprintf(f, "Mode = %s\n", opts->mode ? opts->mode : "switch");

	if((opts->mode && !strcmp(opts->mode, "router")) || (opts->iface && strstr(opts->iface, "."))) {
		/* Router mode needs a point-to-point tun interface. */
		fprintf(f, "DeviceType = tun\n");
	} else {
		fprintf(f, "DeviceType = tap\n");
	}

	if(opts->iface) {
		fprintf(f, "Interface = %s\n", opts->iface);
	}

	if(port && *port) {
		fprintf(f, "Port = %s\n", port);
	}

	if(opts->secret && *opts->secret) {
		fprintf(f, "NetworkSecret = %s\n", opts->secret);
	}

	if(opts->advertise_routes) {
		fprintf(f, "AdvertiseRoutes = yes\n");

		if(opts->advertise_interface && *opts->advertise_interface) {
			fprintf(f, "AdvertiseInterface = %s\n", opts->advertise_interface);
		}

		if(opts->advertise_interval > 0) {
			fprintf(f, "AdvertiseInterval = %d\n", opts->advertise_interval);
		}
	}

	fprintf(f, "AutoConnect = yes\n");

	if(opts->tcponly) {
		fprintf(f, "TCPOnly = yes\n");
	}

	/* Fast failure detection: PING every 10s, drop a link 5s after a missed
	 * PONG, so a dead direct link is quickly replaced by a relayed path. */
	fprintf(f, "PingInterval = 10\n");
	fprintf(f, "PingTimeout = 5\n");
	fprintf(f, "MaxTimeout = 60\n");

	/*
	  Interface plumbing is written as configuration now, so no tinc-up,
	  tinc-down, subnet-up or subnet-down scripts are generated at all.
	*/
	if(opts->ipv4 && *opts->ipv4) {
		fprintf(f, "InterfaceAddress = %s/%s\n", opts->ipv4, opts->prefix && *opts->prefix ? opts->prefix : "24");
	}

	if(opts->bridge && *opts->bridge) {
		fprintf(f, "Bridge = %s\n", opts->bridge);
	}

	/* RouteSubnets installs kernel routes for learned subnets.  It is on by
	 * default in router mode; in switch mode it is off unless explicitly
	 * requested via `RouteSubnets = yes` in the single-file config. */
	if(opts->route_subnets || (!opts->mode || strcmp(opts->mode, "switch"))) {
		fprintf(f, "RouteSubnets = yes\n");
	}

	if(opts->mtu > 0) {
		fprintf(f, "MTU = %d\n", opts->mtu);
	}

	if(opts->mac && *opts->mac) {
		fprintf(f, "MACAddress = %s\n", opts->mac);
	}

	if(opts->address && *opts->address) {
		fprintf(f, "Address = %s\n", opts->address);
	}

	for(int i = 0; i < opts->discovery_count; i++) {
		fprintf(f, "Discovery = %s\n", opts->discovery[i]);
	}

	if(opts->discovery_count) {
		fprintf(f, "DiscoveryInterval = %d\n", discovery_interval > 0 ? discovery_interval : 300);

		if(set_tls_verify) {
			fprintf(f, "DiscoveryTLSVerify = %s\n", tls_verify ? "yes" : "no");
		}
	}

	fclose(f);
	free(kept);

	/* Our own host file carries the advertised subnets. */
	char hostfile[PATH_MAX];
	snprintf(hostfile, sizeof(hostfile), "%s" SLASH "hosts" SLASH "%s", confbase, opts->name);

	/* Reuse ensure_keys() so the Name line and keys stay in one place. */
	if(access(hostfile, R_OK)) {
		FILE *hf = fopen(hostfile, "w");

		if(hf) {
			fprintf(hf, "Name = %s\n", opts->name);
			fclose(hf);
		}
	}

	return true;
}

bool oneline_write_subnets(const up_options_t *opts) {
	char hostfile[PATH_MAX];
	snprintf(hostfile, sizeof(hostfile), "%s" SLASH "hosts" SLASH "%s", confbase, opts->name);

	FILE *fp = fopen(hostfile, "r");
	char *kept = NULL;

	if(fp) {
		char chunk[4096];
		size_t r;
		char *buf = NULL;
		size_t len = 0, size = 0;

		while((r = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
			if(len + r + 1 > size) {
				size = (len + r + 1) * 2;
				buf = xrealloc(buf, size);
			}

			memcpy(buf + len, chunk, r);
			len += r;
			buf[len] = 0;
		}

		fclose(fp);

		if(buf) {
			char *saveptr = NULL;
			size_t outlen = 0, outsize = len + 1;
			char *out = xmalloc(outsize);
			out[0] = 0;

			for(char *line = strtok_r(buf, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
				if(!strncasecmp(line, "Subnet", 6)) {
					continue;
				}

				size_t linelen = strlen(line);

				if(outlen + linelen + 2 > outsize) {
					outsize = (outlen + linelen + 2) * 2;
					out = xrealloc(out, outsize);
				}

				memcpy(out + outlen, line, linelen);
				outlen += linelen;
				out[outlen++] = '\n';
				out[outlen] = 0;
			}

			kept = out;
			free(buf);
		}
	}

	FILE *f = fopen(hostfile, "w");

	if(!f) {
		free(kept);
		return false;
	}

	if(kept && *kept) {
		fputs(kept, f);
	}

	/*
	  tinc wants a *network* address here, and a node owns exactly one
	  address, so publish it as a host route.  The --prefix option is about
	  the address assigned to the interface, which is a different thing.
	*/
	if(opts->ipv4 && *opts->ipv4) {
		fprintf(f, "Subnet = %s/32\n", opts->ipv4);
	}

	/* Extra subnets declared in [node] Subnet = ..., advertised verbatim. */
	if(opts->subnets && *opts->subnets) {
		char *copy = xstrdup(opts->subnets);
		char *saveptr = NULL;

		for(char *sub = strtok_r(copy, "\n", &saveptr); sub; sub = strtok_r(NULL, "\n", &saveptr)) {
			if(*sub) {
				fprintf(f, "Subnet = %s\n", sub);
			}
		}

		free(copy);
	}

	fclose(f);
	free(kept);
	return true;
}

static void usage_up(void) {
	fprintf(stdout,
	        "Usage: tinc up [options] DISCOVERY-URL...\n"
	        "\n"
	        "Create (or reuse) a node configuration and start tinc, in one command.\n"
	        "The node runs in L2 (switch) mode and can join a LAN bridge.\n"
	        "\n"
	        "Options:\n"
	        "  -n, --name NAME        Node name (default: hostname)\n"
	        "      --ip ADDRESS       IPv4 address to assign to the tap interface\n"
	        "      --prefix LEN       Prefix length for --ip (default: 24)\n"
	        "      --iface NAME       Tap interface name (default: tinc)\n"
	        "      --bridge NAME      Add the tap interface to this bridge (e.g. br-lan)\n"
	        "      --mac ADDRESS      Fixed MAC address for the tap interface\n"
	        "      --address ADDR     Our externally reachable address, published\n"
	        "      --mode MODE        switch (default), hub or router\n"
	        "      --no-start         Only write the configuration, do not start tincd\n"
	        "      --secret PASS      Shared network password (NetworkSecret)\n"
	        "      --user USER        Run tincd as USER (drop privileges)\n"
	        "      --record           Print our discovery record and exit\n"
	        "\n"
	        "DISCOVERY-URL is one of:\n"
	        "  txt://domain.tld        A DNS TXT record holding the peer list\n"
	        "  http(s)://host/path     A URL returning the peer list\n"
	        "\n"
	        "Example:\n"
	        "  tinc up --name pi --ip 10.42.0.2 --bridge br-lan txt://vpn.example.com\n");
}

static int parse_up_options(int argc, char *argv[], up_options_t *opts) {
	memset(opts, 0, sizeof(*opts));
	opts->mode = "switch";
	opts->iface = "tinc";
	opts->prefix = "24";
	opts->start = true;

	static const struct option long_options[] = {
		{"name",      required_argument, NULL, 'n'},
		{"ip",        required_argument, NULL, 1000},
		{"prefix",    required_argument, NULL, 1001},
		{"iface",     required_argument, NULL, 1002},
		{"bridge",    required_argument, NULL, 1003},
		{"mac",       required_argument, NULL, 1004},
		{"address",   required_argument, NULL, 1005},
		{"mode",      required_argument, NULL, 1006},
		{"no-start",  no_argument,       NULL, 1007},
		{"record",    no_argument,       NULL, 1008},
		{"config",    required_argument, NULL, 1009},
		{"secret",    required_argument, NULL, 1010},
		{"user",      required_argument, NULL, 1011},
		{"help",      no_argument,       NULL, 'h'},
		{NULL, 0, NULL, 0},
	};

	optind = 1;
	int r;

	while((r = getopt_long(argc, argv, "n:", long_options, NULL)) != EOF) {
		switch(r) {
		case 'n':
			opts->name = optarg;
			break;

		case 1000:
			opts->ipv4 = optarg;
			break;

		case 1001:
			opts->prefix = optarg;
			break;

		case 1002:
			opts->iface = optarg;
			break;

		case 1003:
			opts->bridge = optarg;
			break;

		case 1004:
			opts->mac = optarg;
			break;

		case 1005:
			opts->address = optarg;
			break;

		case 1006:
			opts->mode = optarg;
			break;

		case 1007:
			opts->start = false;
			break;

		case 1008:
			opts->print_record = true;
			break;

		case 1009:
			/* Handled before parsing the other options. */
			opts->profile = optarg;
			break;

		case 1010:
			opts->secret = optarg;
			break;

		case 1011:
			opts->user = optarg;
			break;

		case 'h':
			usage_up();
			exit(0);

		default:
			return -1;
		}
	}

	opts->discovery = argv + optind;
	opts->discovery_count = argc - optind;

	if(!opts->name) {
		char hostname[128] = "";

		if(gethostname(hostname, sizeof(hostname))) {
			fprintf(stderr, "No --name given and the hostname could not be determined.\n");
			return -1;
		}

		hostname[sizeof(hostname) - 1] = 0;

		/* tinc names are restricted to [A-Za-z0-9_] plus dots and dashes. */
		for(char *p = hostname; *p; p++) {
			if(!strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", *p)) {
				*p = '_';
			}
		}

		char *name = xstrdup(hostname);
		opts->name = name;
	}

	if(!check_id(opts->name)) {
		fprintf(stderr, "Invalid node name `%s': only a-z, A-Z, 0-9, _ and - are allowed.\n", opts->name);
		return -1;
	}

	if(opts->discovery_count && !opts->print_record) {
		for(int i = 0; i < opts->discovery_count; i++) {
			char *err = NULL;

			if(!discovery_add(opts->discovery[i], &err)) {
				fprintf(stderr, "%s\n", err ? err : "Invalid discovery URL");
				free(err);
				return -1;
			}

			free(err);
		}
	}

	return 0;
}

/* Simple wrappers so profile.c does not need to know the option struct. */
bool oneline_ensure_keys(const char *name) {
	return oneline_ensure_keys_ex(name, "");
}

bool oneline_write_scripts(const up_options_t *opts) {
	return oneline_write_tinc_up(opts) && oneline_write_tinc_down(opts);
}

int oneline_start_daemon(const up_options_t *opts, const char *port, bool force) {
	char *tincd = NULL;

	if(program_name && strchr(program_name, '/')) {
		char *slash = strrchr(program_name, '/');
		xasprintf(&tincd, "%.*stincd", (int)(slash - program_name) + 1, program_name);
	} else {
		tincd = xstrdup("tincd");
	}

	(void)force;

	/* Build the tincd command line.  Besides -c/-d, pass the profile as
	 * -o KEY=VALUE overrides so `ps` shows the running configuration: the
	 * single-file config is "translated" into command-line arguments. */
	const char *argv[64];
	int argc = 0;

	argv[argc++] = tincd;
	argv[argc++] = "-c";
	argv[argc++] = confbase;
	argv[argc++] = "-d";
	argv[argc++] = "1";

	static char o_name[256];
	static char o_address[128];
	static char o_mode[64];
	static char o_port[32];
	static char o_secret[256];
	static char o_iface[128];

	if(opts && opts->name) {
		snprintf(o_name, sizeof o_name, "Name=%s", opts->name);
		argv[argc++] = "-o"; argv[argc++] = o_name;
	}

	if(opts && opts->ipv4) {
		snprintf(o_address, sizeof o_address, "Address=%s/%s",
		         opts->ipv4, opts->prefix ? opts->prefix : "24");
		argv[argc++] = "-o"; argv[argc++] = o_address;
	}

	if(opts && opts->mode) {
		snprintf(o_mode, sizeof o_mode, "Mode=%s", opts->mode);
		argv[argc++] = "-o"; argv[argc++] = o_mode;
	}

	if(port && *port) {
		snprintf(o_port, sizeof o_port, "Port=%s", port);
		argv[argc++] = "-o"; argv[argc++] = o_port;
	}

	if(opts && opts->secret) {
		snprintf(o_secret, sizeof o_secret, "NetworkSecret=%s", opts->secret);
		argv[argc++] = "-o"; argv[argc++] = o_secret;
	}

	if(opts && opts->tcponly) {
		argv[argc++] = "-o"; argv[argc++] = "TCPOnly=yes";
	}

	if(opts && opts->advertise_routes) {
		argv[argc++] = "-o"; argv[argc++] = "AdvertiseRoutes=yes";
	}

	if(opts && opts->route_subnets) {
		argv[argc++] = "-o"; argv[argc++] = "RouteSubnets=yes";
	}

	if(opts && opts->iface) {
		snprintf(o_iface, sizeof o_iface, "Interface=%s", opts->iface);
		argv[argc++] = "-o"; argv[argc++] = o_iface;
	}

	if(opts && opts->user) {
		argv[argc++] = "-U"; argv[argc++] = (char *)opts->user;
	}

	argv[argc] = NULL;

	int status = run(argv);
	free(tincd);
	return status;
}

int cmd_up(int argc, char *argv[]) {
	up_options_t opts;

	if(parse_up_options(argc, argv, &opts)) {
		return 1;
	}

	/* `tinc up --config FILE` is the declarative form; everything else is
	 * driven by the profile file. */
	if(opts.profile) {
		return profile_up(opts.profile, opts.start, opts.force);
	}

	if(!makedirs(DIR_CONFBASE | DIR_HOSTS | DIR_CACHE)) {
		return 1;
	}

	if(!oneline_write_config(&opts, NULL, 0, true, false)) {
		return 1;
	}

	if(!oneline_ensure_keys_ex(opts.name, "")) {
		fprintf(stderr, "Could not create the key pair for %s.\n", opts.name);
		return 1;
	}

	if(!oneline_write_subnets(&opts)) {
		return 1;
	}

	if(!oneline_write_tinc_up(&opts) || !oneline_write_tinc_down(&opts)) {
		return 1;
	}

	if(opts.print_record) {
		/* Best effort: read our own host file to print the record. */
		char hostfile[PATH_MAX];
		snprintf(hostfile, sizeof(hostfile), "%s" SLASH "hosts" SLASH "%s", confbase, opts.name);
		FILE *fp = fopen(hostfile, "r");

		if(fp) {
			char line[512];

			while(fgets(line, sizeof(line), fp)) {
				fputs(line, stdout);
			}

			fclose(fp);
		}

		return 0;
	}

	fprintf(stderr, "Configuration written to %s\n", confbase);

	if(!opts.start) {
		return 0;
	}

	/* Start tincd with the same configuration directory, passing the
	 * options as -o KEY=VALUE arguments so `ps` shows them. */
	return oneline_start_daemon(&opts, NULL, opts.force);
}

int cmd_down(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!connect_tincd(false)) {
		fprintf(stderr, "tinc is not running for this configuration.\n");
		return 0;
	}

	return cmd_stop(0, NULL);
}

int cmd_record(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	/* In tincctl there is no running daemon to borrow the key from, so read
	 * the host file directly. */
	char hostfile[PATH_MAX];
	char *name = get_my_name(true);

	if(!name) {
		return 1;
	}

	snprintf(hostfile, sizeof(hostfile), "%s" SLASH "hosts" SLASH "%s", confbase, name);

	FILE *fp = fopen(hostfile, "r");

	if(!fp) {
		fprintf(stderr, "Could not open %s: %s\n", hostfile, strerror(errno));
		free(name);
		return 1;
	}

	printf("Name = %s\n", name);

	char line[1024];

	while(fgets(line, sizeof(line), fp)) {
		if(!strncasecmp(line, "Subnet", 6) && strchr("\t =", line[6])) {
			fputs(line, stdout);
		} else if(!strncasecmp(line, "Ed25519PublicKey", 16)) {
			fputs(line, stdout);
		} else if(!strncasecmp(line, "Address", 7)) {
			fputs(line, stdout);
		}
	}

	fclose(fp);
	free(name);
	return 0;
}

#else /* HAVE_WINDOWS */

int cmd_up(int argc, char *argv[]) {
	(void)argc;
	(void)argv;
	fprintf(stderr, "`tinc up' is not implemented on Windows yet.\n");
	return 1;
}

int cmd_down(int argc, char *argv[]) {
	(void)argc;
	(void)argv;
	fprintf(stderr, "`tinc down' is not implemented on Windows yet.\n");
	return 1;
}

int cmd_record(int argc, char *argv[]) {
	(void)argc;
	(void)argv;
	fprintf(stderr, "`tinc record' is not implemented on Windows yet.\n");
	return 1;
}

#endif
