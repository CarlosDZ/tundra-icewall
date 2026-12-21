#include "rules.c"
#include "store.c"
#include "test.h"

static struct store st;
static struct active act;
static char err[STORE_ERR_MAX];
static char text[STORE_TEXT_MAX];

static int parse(const char *s) {
	err[0] = '\0';
	return store_parse(&st, s, strlen(s), err);
}

static int says(const char *s) { return strstr(err, s) != NULL; }

static struct rule make(const char *action, const char *dir,
                        const char *profile) {
	struct rule r;
	char why[RULES_ERR_MAX];
	const char *kv[] = {"direction", dir, "profile", profile};
	rules_parse(&r, action, profile ? 4 : 2, kv, why);
	return r;
}

static unsigned int order(int i) { return st.rs.r[i].id; }

static void test_parse(void) {
	CHECK(parse("") == 0 && st.rs.n == 0 && st.next == 1 &&
	          !st.rs.has_default && st.nclosed == 0,
	      "an empty store: nothing, and the first id is 1");
	CHECK(parse("next 9\n"
	            "default out deny\n"
	            "closed sshd\n"
	            "rule 7 allow direction in protocol tcp port 22 profile "
	            "500-casa\n"
	            "rule 3 deny direction out to 10.0.0.5\n") == 0,
	      "a full store");
	CHECK(st.next == 9 && st.rs.has_default && !st.rs.out_allow &&
	          store_is_closed(&st, "sshd"),
	      "next, default and the closed service");
	CHECK(st.rs.n == 2 && order(0) == 7 && order(1) == 3 &&
	          strcmp(st.rs.r[0].profile, "500-casa") == 0 &&
	          st.rs.r[0].ports[0].lo == 22 && !st.rs.r[1].allow,
	      "the rules, in the order of the file, with id and profile");
	CHECK(parse("rule 12 allow direction in\n") == 0 && st.next == 13,
	      "next is never below the ids");
	CHECK(parse("rule 1 allow direction in\nrule 1 deny direction out\n") < 0 &&
	          says("line 2: rule 1 twice"),
	      "an id twice");
	CHECK(parse("rule 0 allow direction in\n") < 0 &&
	          parse("rule 01 allow direction in\n") < 0 &&
	          parse("rule x allow direction in\n") < 0 &&
	          says("invalid rule id"),
	      "ids 0, 01 and x");
	CHECK(parse("rule 1 allow direction sideways\n") < 0 &&
	          says("line 1: key direction must be in or out"),
	      "a rule is checked as in the files");
	CHECK(parse("rule 1 allow colour red\n") < 0 &&
	          says("key colour unknown key"),
	      "and an unknown key too");
	CHECK(parse("default out deny\ndefault out allow\n") < 0 &&
	          says("a second default"),
	      "two defaults");
	CHECK(parse("closed a b\n") < 0 && parse("closed a/b\n") < 0,
	      "a closed service with a space or a slash");
	CHECK(parse("wat 1\n") < 0 && says("unknown line wat"), "an unknown line");
	CHECK(parse("\n   \nrule 2 allow  direction\tin\n\n") == 0 && st.rs.n == 1,
	      "blank lines and runs of blanks");
}

static void test_format(void) {
	const char *in = "next 9\n"
	                 "default out allow\n"
	                 "closed sshd\n"
	                 "rule 7 allow direction in protocol tcp,udp port "
	                 "22,8000-8100 from 192.168.1.0/24 profile 500-casa\n"
	                 "rule 3 deny direction out to 10.0.0.5\n";
	parse(in);
	size_t n = store_format(&st, text, sizeof(text));
	CHECK(n == strlen(in) && memcmp(text, in, n) == 0,
	      "a store is written back as it was read");
	CHECK(store_format(&st, text, 20) == 0 && text[0] == '\0',
	      "a store that does not fit is not cut");
}

static void test_changes(void) {
	struct rule in = make("allow", "in", NULL);
	struct rule out = make("deny", "out", NULL);
	store_init(&st);
	CHECK(store_add(&st, &in) == 1 && store_add(&st, &out) == 2 &&
	          store_add(&st, &in) == 3 && store_add(&st, &in) == 4,
	      "added rules get 1, 2, 3, 4");
	CHECK(store_remove(&st, 4) == 0 && store_add(&st, &in) == 5,
	      "an id is not given again");
	CHECK(store_remove(&st, 4) < 0, "removing it twice");
	CHECK(st.rs.n == 4 && order(0) == 1 && order(1) == 2 && order(2) == 3 &&
	          order(3) == 5,
	      "the order is kept");

	CHECK(store_move(&st, 5, 1) == 0 && order(0) == 5 && order(1) == 1 &&
	          order(3) == 3,
	      "move to the first place of its way");
	CHECK(store_move(&st, 5, 3) == 0 && order(0) == 1 && order(2) == 3 &&
	          order(3) == 5,
	      "and to the last");
	CHECK(store_move(&st, 3, 1) == 0 && order(0) == 3 && order(1) == 1 &&
	          order(2) == 2 && order(3) == 5,
	      "positions count only the rules of its way");
	CHECK(store_move(&st, 2, 1) == 0 && order(2) == 2,
	      "the only rule of its way stays where it is");
	CHECK(store_move(&st, 1, 4) == -2 && store_move(&st, 1, 0) == -2,
	      "a position beyond the rules of its way");
	CHECK(store_move(&st, 9, 1) == -1, "an unknown id");

	CHECK(store_replace(&st, 2, &in) == 0 && order(2) == 2 &&
	          st.rs.r[2].dir == DIR_IN,
	      "replace keeps the id and the place");
	CHECK(store_replace(&st, 9, &in) < 0, "replace an unknown id");

	store_init(&st);
	st.next = ID_MAX;
	CHECK(store_add(&st, &in) == ID_MAX && store_add(&st, &in) == 0,
	      "no id past the last");
	store_init(&st);
	for (int i = 0; i < RULES_MAX; i++)
		store_add(&st, &in);
	CHECK(store_add(&st, &in) == 0, "no more than 256 added rules");
}

static void test_closed(void) {
	store_init(&st);
	CHECK(store_close(&st, "sshd", 1) == 0 && store_close(&st, "web", 1) == 0 &&
	          store_close(&st, "sshd", 1) == 0 && st.nclosed == 2,
	      "closing twice keeps one");
	CHECK(store_close(&st, "sshd", 0) == 0 && st.nclosed == 1 &&
	          !store_is_closed(&st, "sshd") && store_is_closed(&st, "web"),
	      "opening");
	CHECK(store_close(&st, "nothing", 0) == 0, "opening what is open");
	CHECK(store_close(&st, "a b", 1) < 0, "a name with a space");
}

static void test_active(void) {
	const char *two[] = {"500-casa", "100-cafe", "500-casa"};
	CHECK(active_set(&act, 3, two, err) == 0 && act.n == 2 &&
	          active_has(&act, "100-cafe") && active_has(&act, "500-casa"),
	      "the active profiles, once each");
	const char *bad[] = {"ok", ".hidden"};
	CHECK(active_set(&act, 2, bad, err) < 0 && act.n == 2 &&
	          strstr(err, "invalid profile: .hidden"),
	      "an invalid name changes nothing");
	CHECK(active_set(&act, 0, NULL, err) == 0 && act.n == 0, "none active");
	const char *t = "500-casa\n100-cafe\n";
	CHECK(active_parse(&act, t, strlen(t), err) == 0 && act.n == 2 &&
	          active_format(&act, text, sizeof(text)) == strlen(t) &&
	          memcmp(text, t, strlen(t)) == 0,
	      "read and written back");
	CHECK(active_parse(&act, "a b\n", 4, err) < 0, "two names in a line");
}

static void test_profiles(void) {
	store_init(&st);
	struct rule a = make("allow", "in", "500-a");
	struct rule b = make("allow", "in", "300-b");
	struct rule all = make("deny", "out", NULL);
	store_add(&st, &a);
	store_add(&st, &b);
	store_add(&st, &all);
	const char *on[] = {"500-a"};
	active_set(&act, 1, on, err);

	const char *swap[] = {"500-a", "300-a", "300-b", "400-b"};
	CHECK(profiles_rename(&st, &act, 4, swap, err) == 0 &&
	          strcmp(st.rs.r[0].profile, "300-a") == 0 &&
	          strcmp(st.rs.r[1].profile, "400-b") == 0 &&
	          !st.rs.r[2].profile[0] && active_has(&act, "300-a") &&
	          !active_has(&act, "500-a"),
	      "a rename moves the rules and the active profile");
	const char *cycle[] = {"300-a", "400-b", "400-b", "300-a"};
	CHECK(profiles_rename(&st, &act, 4, cycle, err) == 0 &&
	          strcmp(st.rs.r[0].profile, "400-b") == 0 &&
	          strcmp(st.rs.r[1].profile, "300-a") == 0,
	      "every name changes at once, even in a cycle");
	const char *taken[] = {"400-b", "300-a"};
	CHECK(profiles_rename(&st, &act, 2, taken, err) < 0 &&
	          strstr(err, "profile 300-a is in use") &&
	          strcmp(st.rs.r[0].profile, "400-b") == 0,
	      "a new name that is in use and does not move");
	const char *twice[] = {"400-b", "1-x", "400-b", "2-x"};
	CHECK(profiles_rename(&st, &act, 4, twice, err) < 0 &&
	          strstr(err, "400-b renamed twice"),
	      "a name renamed twice");
	const char *odd[] = {"400-b"};
	CHECK(profiles_rename(&st, &act, 1, odd, err) < 0, "an odd count");

	const char *gone[] = {"400-b"};
	CHECK(profiles_forget(&st, &act, 1, gone, err) == 0 && st.rs.n == 2 &&
	          strcmp(st.rs.r[0].profile, "300-a") == 0 && act.n == 0,
	      "forget drops its rules and its active mark");
	const char *bad[] = {"a/b"};
	CHECK(profiles_forget(&st, &act, 1, bad, err) < 0, "forget a bad name");
}

static char before[STORE_TEXT_MAX], after[STORE_TEXT_MAX];

static void snapshot(char *buf) {
	size_t n = store_format(&st, buf, STORE_TEXT_MAX / 2);
	active_format(&act, buf + n, STORE_TEXT_MAX / 2);
}

static int undone(int n, const char *const *pairs) {
	const char *back[16];
	for (int i = 0; i < n; i += 2) {
		back[i] = pairs[i + 1];
		back[i + 1] = pairs[i];
	}
	snapshot(before);
	if (profiles_rename(&st, &act, n, pairs, err) < 0)
		return 0;
	snapshot(after);
	if (strcmp(before, after) == 0 && n > 0)
		return 0;
	if (profiles_rename(&st, &act, n, back, err) < 0)
		return 0;
	snapshot(after);
	return strcmp(before, after) == 0;
}

static void test_undo(void) {
	const char *names[] = {"100-a", "200-b", "300-c", "400-d", "500-e"};
	store_init(&st);
	for (int i = 0; i < 5; i++) {
		struct rule r =
		    make(i % 2 ? "deny" : "allow", i % 3 ? "in" : "out", names[i]);
		store_add(&st, &r);
		struct rule all = make("allow", "in", NULL);
		store_add(&st, &all);
	}
	struct rule again = make("deny", "out", "300-c");
	store_add(&st, &again);
	store_close(&st, "sshd", 1);
	st.rs.has_default = 1;
	const char *on[] = {"400-d", "100-a", "900-z"};
	active_set(&act, 3, on, err);

	const char *cascade[] = {"500-e", "300-e", "300-c",
	                         "400-c", "400-d", "500-d"};
	CHECK(undone(6, cascade), "a cascade renamed back leaves what there was");
	const char *swap[] = {"100-a", "200-b", "200-b", "100-a"};
	CHECK(undone(4, swap), "and so does a swap");
	const char *text[] = {"200-b", "200-casa"};
	CHECK(undone(2, text), "and a new text part");
	const char *idle[] = {"900-z", "800-z", "700-y", "600-y"};
	CHECK(undone(4, idle),
	      "and a profile only active, or with nothing, renamed too");
	const char *taken[] = {"100-a", "200-b"};
	snapshot(before);
	profiles_rename(&st, &act, 2, taken, err);
	snapshot(after);
	CHECK(strcmp(before, after) == 0, "a refused rename changes nothing");
}

int main(void) {
	test_parse();
	test_format();
	test_changes();
	test_closed();
	test_active();
	test_profiles();
	test_undo();
	return test_summary();
}
