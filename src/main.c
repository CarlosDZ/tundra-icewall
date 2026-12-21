#include "files.h"
#include "nlio.h"
#include "policy.h"
#include "sandbox.h"

#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>

#define EXIT_OK 0
#define EXIT_FAIL 1
#define EXIT_USAGE 2

#define BATCH_MAX (1024 * 1024)
#define FIRST_SEQ 1

#ifndef TUNDRA_ICEWALL_TOR_USER
#define TUNDRA_ICEWALL_TOR_USER "tor"
#endif
#ifndef TUNDRA_ICEWALL_NET_USER
#define TUNDRA_ICEWALL_NET_USER "tundra-network"
#endif
#define TOR_TRANS_PORT 9040
#define TOR_DNS_PORT 5353

static unsigned char batch[BATCH_MAX];
static struct ruleset rules;
static struct tor_mode tor;
static int tor_known;

static void usage(FILE *f) {
	fprintf(f, "usage: tundra-icewall check [directory]\n"
	           "       tundra-icewall load [directory]\n"
	           "       tundra-icewall boot [directory]\n"
	           "       tundra-icewall lockdown\n"
	           "       tundra-icewall tor on|off [directory]\n"
	           "       tundra-icewall status\n"
	           "       tundra-icewall --version\n");
}

static int read_rules(const char *dir) {
	char err[FILES_ERR_MAX];
	int r = files_load(dir, &rules, err);
	if (r < 0) {
		fprintf(stderr, "%s\n", err);
		return r == -2 ? EXIT_USAGE : EXIT_FAIL;
	}
	int n = policy_count(&rules);
	if (n > POLICY_KERNEL_RULES_MAX) {
		fprintf(stderr, "%s: the rules expand to %d, more than %d\n", dir, n,
		        POLICY_KERNEL_RULES_MAX);
		return EXIT_USAGE;
	}
	return 0;
}

static void tor_users(void) {
	tor.trans_port = TOR_TRANS_PORT;
	tor.dns_port = TOR_DNS_PORT;
	tor.nuids = 0;
	const struct passwd *pw = getpwnam(TUNDRA_ICEWALL_TOR_USER);
	if (!pw)
		return;
	tor.uids[tor.nuids++] = pw->pw_uid;
	pw = getpwnam(TUNDRA_ICEWALL_NET_USER);
	if (pw)
		tor.uids[tor.nuids++] = pw->pw_uid;
	tor_known = 1;
}

static int open_kernel(void) {
	int fd = nlio_open(BATCH_MAX);
	if (fd < 0) {
		perror("netlink error");
		return -1;
	}
	if (sandbox_enter(fd) < 0)
		return -1;
	return fd;
}

enum kind { KIND_POLICY, KIND_LOCKDOWN, KIND_TOR };

static int commit(int fd, enum kind k) {
	static const char *const names[] = {"policy", "lockdown", "tor mode"};
	struct nfbuf b;
	nfbuf_init(&b, batch, sizeof(batch), FIRST_SEQ);
	uint32_t last = k == KIND_LOCKDOWN ? policy_lockdown(&b)
	                : k == KIND_TOR    ? policy_tor(&b, &tor)
	                                   : policy_build(&b, &rules);
	if (!last) {
		fprintf(stderr, "the policy does not fit in a transaction\n");
		return -1;
	}
	if (nlio_commit(fd, b.data, b.len, FIRST_SEQ, last) < 0) {
		fprintf(stderr, "the kernel refused the %s: %s\n", names[k],
		        strerror(errno));
		return -1;
	}
	return 0;
}

static int read_state(int fd, char state[NLIO_STATE_MAX]) {
	struct nfbuf b;
	nfbuf_init(&b, batch, sizeof(batch), FIRST_SEQ);
	uint32_t seq = policy_query(&b);
	int r = nlio_table_state(fd, b.data, b.len, seq, state);
	if (r < 0)
		fprintf(stderr, "cannot read the table: %s\n", strerror(errno));
	return r;
}

static int tor_load(int fd) {
	if (!tor_known) {
		fprintf(stderr, "user %s not found\n", TUNDRA_ICEWALL_TOR_USER);
		return -1;
	}
	return commit(fd, KIND_TOR);
}

static int tor_kept(int fd, int code) {
	if (tor_load(fd) < 0)
		return EXIT_FAIL;
	if (code)
		fprintf(stderr, "tor mode stays; the rules apply when it goes off\n");
	else
		printf("tor mode on; the rules apply when it goes off\n");
	return code;
}

static int cmd_check(const char *dir) {
	int code = read_rules(dir);
	if (code)
		return code;
	printf("%s: %d rules, out %s\n", dir, rules.n,
	       rules.has_default && rules.out_allow ? "allowed" : "denied");
	return EXIT_OK;
}

static int cmd_load(const char *dir, int boot) {
	int code = read_rules(dir);
	tor_users();
	int fd = open_kernel();
	if (fd < 0)
		return EXIT_FAIL;
	char state[NLIO_STATE_MAX];
	int r = read_state(fd, state);
	if (r < 0)
		return EXIT_FAIL;
	if (r && strcmp(state, POLICY_STATE_TOR) == 0)
		return tor_kept(fd, code);
	if (!code && commit(fd, KIND_POLICY) < 0)
		code = EXIT_FAIL;
	if (!code) {
		printf("policy loaded: %d rules, out %s\n", rules.n,
		       rules.has_default && rules.out_allow ? "allowed" : "denied");
		return EXIT_OK;
	}
	if (!boot) {
		fprintf(stderr, "the policy in the kernel is left as it was\n");
		return code;
	}
	if (commit(fd, KIND_LOCKDOWN) == 0)
		fprintf(stderr, "lockdown loaded: only local traffic\n");
	return code;
}

static int cmd_tor(const char *what, const char *dir) {
	int on = strcmp(what, "on") == 0;
	if (!on && strcmp(what, "off") != 0) {
		usage(stderr);
		return EXIT_USAGE;
	}
	int code = on ? 0 : read_rules(dir);
	tor_users();
	int fd = open_kernel();
	if (fd < 0)
		return EXIT_FAIL;
	if (on) {
		if (tor_load(fd) < 0)
			return EXIT_FAIL;
		printf("tor mode on: only %s and %s go out, TCP and DNS through tor\n",
		       TUNDRA_ICEWALL_TOR_USER, TUNDRA_ICEWALL_NET_USER);
		return EXIT_OK;
	}
	char state[NLIO_STATE_MAX];
	int r = read_state(fd, state);
	if (r < 0)
		return EXIT_FAIL;
	if (!r || strcmp(state, POLICY_STATE_TOR) != 0) {
		printf("tor mode is off\n");
		return EXIT_OK;
	}
	if (!code && commit(fd, KIND_POLICY) < 0)
		code = EXIT_FAIL;
	if (code) {
		fprintf(stderr, "tor mode stays\n");
		return code;
	}
	printf("tor mode off; policy loaded: %d rules, out %s\n", rules.n,
	       rules.has_default && rules.out_allow ? "allowed" : "denied");
	return EXIT_OK;
}

static int cmd_lockdown(void) {
	int fd = open_kernel();
	if (fd < 0 || commit(fd, KIND_LOCKDOWN) < 0)
		return EXIT_FAIL;
	printf("lockdown loaded: only local traffic\n");
	return EXIT_OK;
}

static int cmd_status(void) {
	char state[NLIO_STATE_MAX];
	int fd = open_kernel();
	if (fd < 0)
		return EXIT_FAIL;
	int r = read_state(fd, state);
	if (r < 0)
		return EXIT_FAIL;
	if (r == 0)
		printf("none\n");
	else if (strcmp(state, POLICY_STATE_POLICY) == 0 ||
	         strcmp(state, POLICY_STATE_LOCKDOWN) == 0 ||
	         strcmp(state, POLICY_STATE_TOR) == 0)
		printf("%s\n", state);
	else
		printf("unknown\n");
	return EXIT_OK;
}

int main(int argc, char *argv[]) {
	const char *cmd = argc > 1 ? argv[1] : "";
	const char *dir = argc > 2 ? argv[2] : TUNDRA_ICEWALL_DIR;
	int is_tor = strcmp(cmd, "tor") == 0;
	int takes_dir = strcmp(cmd, "check") == 0 || strcmp(cmd, "load") == 0 ||
	                strcmp(cmd, "boot") == 0;

	if (strcmp(cmd, "--version") == 0 && argc == 2) {
		printf("tundra-icewall %s\n", TUNDRA_ICEWALL_VERSION);
		return EXIT_OK;
	}
	if ((strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) && argc == 2) {
		usage(stdout);
		return EXIT_OK;
	}
	if (argc < 2 ||
	    argc > (is_tor      ? 4
	            : takes_dir ? 3
	                        : 2) ||
	    (is_tor && argc < 3)) {
		usage(stderr);
		return EXIT_USAGE;
	}
	if (is_tor)
		return cmd_tor(argv[2], argc > 3 ? argv[3] : TUNDRA_ICEWALL_DIR);
	if (strcmp(cmd, "check") == 0)
		return cmd_check(dir);
	if (strcmp(cmd, "load") == 0)
		return cmd_load(dir, 0);
	if (strcmp(cmd, "boot") == 0)
		return cmd_load(dir, 1);
	if (strcmp(cmd, "lockdown") == 0)
		return cmd_lockdown();
	if (strcmp(cmd, "status") == 0)
		return cmd_status();
	usage(stderr);
	return EXIT_USAGE;
}
