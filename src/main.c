#include "files.h"
#include "nlio.h"
#include "plan.h"
#include "policy.h"
#include "sandbox.h"
#include "state.h"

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

enum keep { KEEP_IF_LOADED, KEEP_ALWAYS };

static unsigned char batch[BATCH_MAX];
static struct ruleset root;
static struct ruleset merged;
static struct store store;
static struct active active;
static struct onion_set onions;
static struct closures closures;
static struct tor_mode tor;
static int tor_known;
static int closures_known;

static void usage(FILE *f) {
	fprintf(f,
	        "usage: tundra-icewall check [directory]\n"
	        "       tundra-icewall load [directory]\n"
	        "       tundra-icewall boot [directory]\n"
	        "       tundra-icewall lockdown\n"
	        "       tundra-icewall tor on|off [directory]\n"
	        "       tundra-icewall status\n"
	        "       tundra-icewall list\n"
	        "       tundra-icewall add allow|deny <key> <value>...\n"
	        "       tundra-icewall replace <id> allow|deny <key> <value>...\n"
	        "       tundra-icewall remove <id>\n"
	        "       tundra-icewall move <id> <position>\n"
	        "       tundra-icewall default out allow|deny|file\n"
	        "       tundra-icewall onion close|open <service>\n"
	        "       tundra-icewall active [profile]...\n"
	        "       tundra-icewall rename <old> <new> [<old> <new>]...\n"
	        "       tundra-icewall forget <profile>...\n"
	        "       tundra-icewall --version\n");
}

static int code_of(int r) { return r == -2 ? EXIT_USAGE : EXIT_FAIL; }

static int read_root(const char *dir) {
	char err[FILES_ERR_MAX];
	int r = files_load(dir, &root, err);
	if (r < 0) {
		fprintf(stderr, "%s\n", err);
		return code_of(r);
	}
	return 0;
}

static int read_state(void) {
	char err[STATE_ERR_MAX];
	int r = state_read_store(&store, err);
	if (r == 0)
		r = state_read_active(&active, err);
	if (r < 0) {
		fprintf(stderr, "%s\n", err);
		return code_of(r);
	}
	return 0;
}

static int load_onions(int always) {
	char err[STATE_ERR_MAX];
	onion_init(&onions);
	closures.n = 0;
	if (always || store.nclosed) {
		int r = state_read_onions(&onions, err);
		if (r < 0) {
			fprintf(stderr, "%s\n", err);
			return code_of(r);
		}
	}
	if (plan_closures(&closures, &onions, &store) < 0) {
		fprintf(stderr, "more than %d onion ports closed\n",
		        POLICY_CLOSURES_MAX);
		return EXIT_USAGE;
	}
	return 0;
}

static int read_added(void) {
	int code = read_state();
	if (!code)
		code = load_onions(0);
	closures_known = !code;
	return code;
}

static int merge(const char *dir, int code) {
	if (code)
		return code;
	plan_merge(&merged, &root, &store, &active);
	int n = policy_count(&merged);
	if (n > POLICY_KERNEL_RULES_MAX) {
		fprintf(stderr, "%s: the rules expand to %d, more than %d\n", dir, n,
		        POLICY_KERNEL_RULES_MAX);
		return EXIT_USAGE;
	}
	return 0;
}

static int prepare(const char *dir) {
	int code = read_root(dir);
	int added = read_added();
	return merge(dir, code ? code : added);
}

static void tor_users(void) {
	tor.trans_port = TOR_TRANS_PORT;
	tor.dns_port = TOR_DNS_PORT;
	tor.nuids = 0;
	tor_known = 0;
	const struct passwd *pw = getpwnam(TUNDRA_ICEWALL_TOR_USER);
	if (!pw) {
		closures.n = 0;
		return;
	}
	tor.uids[tor.nuids++] = pw->pw_uid;
	closures.uid = pw->pw_uid;
	pw = getpwnam(TUNDRA_ICEWALL_NET_USER);
	if (pw)
		tor.uids[tor.nuids++] = pw->pw_uid;
	tor_known = 1;
}

static int open_kernel(int dir_fd) {
	int fd = nlio_open(BATCH_MAX);
	if (fd < 0) {
		perror("netlink error");
		return -1;
	}
	if (sandbox_enter(fd, dir_fd) < 0)
		return -1;
	return fd;
}

enum kind { KIND_POLICY, KIND_LOCKDOWN, KIND_TOR };

static int commit(int fd, enum kind k) {
	static const char *const names[] = {"policy", "lockdown", "tor mode"};
	struct nfbuf b;
	nfbuf_init(&b, batch, sizeof(batch), FIRST_SEQ);
	uint32_t last = k == KIND_LOCKDOWN ? policy_lockdown(&b)
	                : k == KIND_TOR    ? policy_tor(&b, &tor, &closures)
	                                   : policy_build(&b, &merged, &closures);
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

static int read_kernel(int fd, char state[NLIO_STATE_MAX]) {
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
	if (closures_known && tor_load(fd) < 0)
		return EXIT_FAIL;
	if (code)
		fprintf(stderr, "tor mode stays; the rules apply when it goes off\n");
	else
		printf("tor mode on; the rules apply when it goes off\n");
	return code;
}

static void say_policy(void) {
	printf("policy loaded: %d rules, out %s\n", merged.n,
	       merged.out_allow ? "allowed" : "denied");
}

static int cmd_check(const char *dir) {
	if (sandbox_drop() < 0)
		return EXIT_FAIL;
	int code = read_root(dir);
	if (code)
		return code;
	int n = policy_count(&root);
	if (n > POLICY_KERNEL_RULES_MAX) {
		fprintf(stderr, "%s: the rules expand to %d, more than %d\n", dir, n,
		        POLICY_KERNEL_RULES_MAX);
		return EXIT_USAGE;
	}
	printf("%s: %d rules, out %s\n", dir, root.n,
	       root.has_default && root.out_allow ? "allowed" : "denied");
	return EXIT_OK;
}

static int cmd_load(const char *dir, int boot) {
	state_lock(0);
	int code = prepare(dir);
	tor_users();
	int fd = open_kernel(-1);
	if (fd < 0)
		return EXIT_FAIL;
	char state[NLIO_STATE_MAX];
	int r = read_kernel(fd, state);
	if (r < 0)
		return EXIT_FAIL;
	if (r && strcmp(state, POLICY_STATE_TOR) == 0)
		return tor_kept(fd, code);
	if (!code && commit(fd, KIND_POLICY) < 0)
		code = EXIT_FAIL;
	if (!code) {
		say_policy();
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
	state_lock(0);
	int code = on ? read_added() : prepare(dir);
	if (on && code) {
		fprintf(stderr,
		        "tor mode not loaded: the firewall is left as it was\n");
		return code;
	}
	tor_users();
	int fd = open_kernel(-1);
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
	int r = read_kernel(fd, state);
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
	printf("tor mode off; policy loaded: %d rules, out %s\n", merged.n,
	       merged.out_allow ? "allowed" : "denied");
	return EXIT_OK;
}

static int cmd_lockdown(void) {
	int fd = open_kernel(-1);
	if (fd < 0 || commit(fd, KIND_LOCKDOWN) < 0)
		return EXIT_FAIL;
	printf("lockdown loaded: only local traffic\n");
	return EXIT_OK;
}

static int cmd_status(void) {
	char state[NLIO_STATE_MAX];
	int fd = open_kernel(-1);
	if (fd < 0)
		return EXIT_FAIL;
	int r = read_kernel(fd, state);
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

static void print_line(void *ctx, const char *line) {
	(void)ctx;
	printf("%s\n", line);
}

static int cmd_list(void) {
	if (sandbox_drop() < 0)
		return EXIT_FAIL;
	int code = read_root(TUNDRA_ICEWALL_DIR);
	if (!code)
		code = read_state();
	if (!code)
		code = load_onions(1);
	if (code)
		return code;
	if (plan_list(&root, &store, &active, &onions, &closures, print_line,
	              NULL) < 0) {
		fprintf(stderr, "a rule does not fit in a line\n");
		return EXIT_FAIL;
	}
	return fflush(stdout) == 0 ? EXIT_OK : EXIT_FAIL;
}

static int apply_change(int lock, enum keep keep, int store_changed,
                        const char *done) {
	int code = merge(TUNDRA_ICEWALL_DIR, read_root(TUNDRA_ICEWALL_DIR));
	if (keep == KEEP_IF_LOADED && code) {
		fprintf(stderr, "nothing is changed\n");
		return code;
	}
	if (store_changed && state_stage_store(lock, &store) < 0)
		return EXIT_FAIL;
	if (keep == KEEP_ALWAYS) {
		if (store_changed && state_commit_store(lock) < 0)
			return EXIT_FAIL;
		if (state_write_active(&active) < 0)
			return EXIT_FAIL;
		if (code) {
			fprintf(stderr,
			        "saved; the policy in the kernel is left as it was\n");
			return code;
		}
	}
	tor_users();
	int fd = open_kernel(keep == KEEP_IF_LOADED ? lock : -1);
	if (fd < 0)
		return EXIT_FAIL;
	char state[NLIO_STATE_MAX];
	int r = read_kernel(fd, state);
	if (r < 0)
		return EXIT_FAIL;
	int in_tor = r && strcmp(state, POLICY_STATE_TOR) == 0;
	if (in_tor ? tor_load(fd) < 0 : commit(fd, KIND_POLICY) < 0) {
		if (keep == KEEP_IF_LOADED)
			fprintf(stderr, "nothing is changed\n");
		return EXIT_FAIL;
	}
	if (keep == KEEP_IF_LOADED && store_changed &&
	    state_commit_store(lock) < 0) {
		fprintf(stderr, "the policy is loaded, but the change is not saved\n");
		return EXIT_FAIL;
	}
	if (done)
		printf("%s\n", done);
	if (in_tor)
		printf("tor mode on; the rules apply when it goes off\n");
	else
		say_policy();
	return EXIT_OK;
}

static int begin(void) {
	int lock = state_lock(1);
	if (lock < 0)
		return -1;
	return read_state() ? -1 : lock;
}

static int parse_id(const char *s, unsigned int *id) {
	if (store_parse_id(s, id) == 0)
		return 0;
	fprintf(stderr, "invalid rule id: %s\n", s);
	return -1;
}

static int no_rule(unsigned int id) {
	fprintf(stderr, "no added rule %u\n", id);
	return EXIT_USAGE;
}

static int cmd_add(int argc, char *argv[]) {
	struct rule r;
	char err[RULES_ERR_MAX], done[32];
	if (rules_parse(&r, argv[2], argc - 3, (const char *const *)argv + 3, err) <
	    0) {
		fprintf(stderr, "%s\n", err);
		return EXIT_USAGE;
	}
	int lock = begin();
	if (lock < 0)
		return EXIT_FAIL;
	unsigned int id = store_add(&store, &r);
	if (!id) {
		fprintf(stderr, "more than %d added rules\n", RULES_MAX);
		return EXIT_USAGE;
	}
	int code = load_onions(0);
	if (code)
		return code;
	snprintf(done, sizeof(done), "added %u", id);
	return apply_change(lock, KEEP_IF_LOADED, 1, done);
}

static int cmd_replace(int argc, char *argv[]) {
	struct rule r;
	unsigned int id;
	char err[RULES_ERR_MAX];
	if (parse_id(argv[2], &id) < 0)
		return EXIT_USAGE;
	if (rules_parse(&r, argv[3], argc - 4, (const char *const *)argv + 4, err) <
	    0) {
		fprintf(stderr, "%s\n", err);
		return EXIT_USAGE;
	}
	int lock = begin();
	if (lock < 0)
		return EXIT_FAIL;
	if (store_replace(&store, id, &r) < 0)
		return no_rule(id);
	int code = load_onions(0);
	return code ? code : apply_change(lock, KEEP_IF_LOADED, 1, NULL);
}

static int cmd_remove(const char *which) {
	unsigned int id;
	if (parse_id(which, &id) < 0)
		return EXIT_USAGE;
	int lock = begin();
	if (lock < 0)
		return EXIT_FAIL;
	if (store_remove(&store, id) < 0)
		return no_rule(id);
	int code = load_onions(0);
	return code ? code : apply_change(lock, KEEP_IF_LOADED, 1, NULL);
}

static int cmd_move(const char *which, const char *where) {
	unsigned int id, pos;
	if (parse_id(which, &id) < 0)
		return EXIT_USAGE;
	if (store_parse_id(where, &pos) < 0) {
		fprintf(stderr, "invalid position: %s\n", where);
		return EXIT_USAGE;
	}
	int lock = begin();
	if (lock < 0)
		return EXIT_FAIL;
	int r = store_move(&store, id, (int)pos);
	if (r == -1)
		return no_rule(id);
	if (r < 0) {
		fprintf(stderr, "position %u is beyond the added rules of its way\n",
		        pos);
		return EXIT_USAGE;
	}
	int code = load_onions(0);
	return code ? code : apply_change(lock, KEEP_IF_LOADED, 1, NULL);
}

static int cmd_default(const char *what, const char *value) {
	int allow = strcmp(value, "allow") == 0;
	int file = strcmp(value, "file") == 0;
	if (strcmp(what, "out") != 0 ||
	    (!allow && !file && strcmp(value, "deny") != 0)) {
		usage(stderr);
		return EXIT_USAGE;
	}
	int lock = begin();
	if (lock < 0)
		return EXIT_FAIL;
	store.rs.has_default = !file;
	store.rs.out_allow = allow;
	int code = load_onions(0);
	return code ? code : apply_change(lock, KEEP_IF_LOADED, 1, NULL);
}

static int closable(const char *name) {
	int found = 0;
	for (int i = 0; i < onions.n; i++) {
		const struct onion_service *s = &onions.s[i];
		if (strcmp(s->name, name) != 0)
			continue;
		found = 1;
		for (int k = 0; k < s->nports; k++)
			if (!onion_closable(&s->ports[k])) {
				fprintf(stderr,
				        "%s cannot be closed: it leads to %s, which the "
				        "firewall cannot tell apart\n",
				        name, s->ports[k].target);
				return EXIT_FAIL;
			}
	}
	if (!found) {
		fprintf(stderr, "no onion service %s\n", name);
		return EXIT_USAGE;
	}
	return EXIT_OK;
}

static int cmd_onion(const char *what, const char *name) {
	int close = strcmp(what, "close") == 0;
	if (!close && strcmp(what, "open") != 0) {
		usage(stderr);
		return EXIT_USAGE;
	}
	int lock = begin();
	if (lock < 0)
		return EXIT_FAIL;
	int code = load_onions(1);
	if (code)
		return code;
	if (close && (code = closable(name)))
		return code;
	if (!close && !store_is_closed(&store, name) &&
	    onion_find(&onions, name) < 0) {
		fprintf(stderr, "no onion service %s\n", name);
		return EXIT_USAGE;
	}
	if (store_close(&store, name, close) < 0) {
		fprintf(stderr, "more than %d onion services closed\n",
		        STORE_ONION_MAX);
		return EXIT_USAGE;
	}
	if (plan_closures(&closures, &onions, &store) < 0) {
		fprintf(stderr, "more than %d onion ports closed\n",
		        POLICY_CLOSURES_MAX);
		return EXIT_USAGE;
	}
	return apply_change(lock, KEEP_IF_LOADED, 1, NULL);
}

static int cmd_profiles(int argc, char *argv[]) {
	char err[STORE_ERR_MAX];
	const char *cmd = argv[1];
	const char *const *names = (const char *const *)argv + 2;
	int n = argc - 2;
	int lock = begin();
	if (lock < 0)
		return EXIT_FAIL;
	int store_changed = strcmp(cmd, "active") != 0;
	int r = !store_changed ? active_set(&active, n, names, err)
	        : strcmp(cmd, "rename") == 0
	            ? profiles_rename(&store, &active, n, names, err)
	            : profiles_forget(&store, &active, n, names, err);
	if (r < 0) {
		fprintf(stderr, "%s\n", err);
		return EXIT_USAGE;
	}
	int code = load_onions(0);
	return code ? code : apply_change(lock, KEEP_ALWAYS, store_changed, NULL);
}

struct command {
	const char *name;
	int min;
	int max;
};

static const struct command commands[] = {
    {"check", 2, 3},    {"load", 2, 3},    {"boot", 2, 3},
    {"lockdown", 2, 2}, {"tor", 3, 4},     {"status", 2, 2},
    {"list", 2, 2},     {"add", 3, -1},    {"replace", 4, -1},
    {"remove", 3, 3},   {"move", 4, 4},    {"default", 4, 4},
    {"onion", 4, 4},    {"active", 2, -1}, {"rename", 4, -1},
    {"forget", 3, -1},
};

static int arity_ok(const char *cmd, int argc) {
	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
		if (strcmp(cmd, commands[i].name) == 0)
			return argc >= commands[i].min &&
			       (commands[i].max < 0 || argc <= commands[i].max);
	return 0;
}

int main(int argc, char *argv[]) {
	const char *cmd = argc > 1 ? argv[1] : "";
	const char *dir = argc > 2 ? argv[2] : TUNDRA_ICEWALL_DIR;

	if (strcmp(cmd, "--version") == 0 && argc == 2) {
		printf("tundra-icewall %s\n", TUNDRA_ICEWALL_VERSION);
		return EXIT_OK;
	}
	if ((strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) && argc == 2) {
		usage(stdout);
		return EXIT_OK;
	}
	if (!arity_ok(cmd, argc)) {
		usage(stderr);
		return EXIT_USAGE;
	}
	if (strcmp(cmd, "tor") == 0)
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
	if (strcmp(cmd, "list") == 0)
		return cmd_list();
	if (strcmp(cmd, "add") == 0)
		return cmd_add(argc, argv);
	if (strcmp(cmd, "replace") == 0)
		return cmd_replace(argc, argv);
	if (strcmp(cmd, "remove") == 0)
		return cmd_remove(argv[2]);
	if (strcmp(cmd, "move") == 0)
		return cmd_move(argv[2], argv[3]);
	if (strcmp(cmd, "default") == 0)
		return cmd_default(argv[2], argv[3]);
	if (strcmp(cmd, "onion") == 0)
		return cmd_onion(argv[2], argv[3]);
	return cmd_profiles(argc, argv);
}
