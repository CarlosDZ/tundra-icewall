#include "onion.c"
#include "plan.c"
#include "rules.c"
#include "store.c"
#include "test.h"

#include <arpa/inet.h>

static struct ruleset root, out;
static struct store st;
static struct active act;
static struct onion_set o;
static struct closures cl;
static struct tconf g;
static char lines[64][RULES_LINE_MAX + 3 * RULES_FILE_MAX + 64];
static int nlines;

static void file(const char *name, const char *text) {
	char err[RULES_ERR_MAX];
	int first = root.n;
	tconf_parse(text, strlen(text), &g);
	rules_add(&root, &g, err);
	for (int k = first; k < root.n; k++)
		snprintf(root.r[k].file, sizeof(root.r[k].file), "%s", name);
}

static void added(const char *text) {
	char err[STORE_ERR_MAX];
	store_parse(&st, text, strlen(text), err);
}

static void services(const char *text) {
	char err[ONION_ERR_MAX];
	onion_init(&o);
	onion_parse(&o, text, strlen(text), err);
}

static void collect(void *ctx, const char *line) {
	(void)ctx;
	if (nlines < 64)
		snprintf(lines[nlines++], sizeof(lines[0]), "%s", line);
}

static int listed(void) {
	nlines = 0;
	return plan_list(&root, &st, &act, &o, &cl, collect, NULL);
}

static int line_is(int i, const char *want) {
	return i < nlines && strcmp(lines[i], want) == 0;
}

static void test_merge(void) {
	rules_init(&root);
	file("500-base.rules", "default {\n out = allow\n}\n"
	                       "allow {\n direction = in\n protocol = tcp\n"
	                       " port = 22\n}\n");
	added("rule 4 deny direction in protocol tcp port 22 from 10.0.0.9\n"
	      "rule 5 allow direction in protocol tcp port 8080 profile 500-casa\n"
	      "rule 6 allow direction out\n");
	active_init(&act);
	plan_merge(&out, &root, &st, &act);
	CHECK(out.n == 3 && out.r[0].allow && !out.r[1].allow && out.r[1].id == 4 &&
	          out.r[2].id == 6,
	      "the files first, then the added ones; a profile not active is out");
	CHECK(out.has_default && out.out_allow, "the default of the files");
	const char *casa[] = {"500-casa"};
	active_set(&act, 1, casa, NULL);
	plan_merge(&out, &root, &st, &act);
	CHECK(out.n == 4 && out.r[2].id == 5 && out.r[3].id == 6,
	      "an active profile brings its rules in, in their place");
	added("default out deny\n");
	plan_merge(&out, &root, &st, &act);
	CHECK(out.has_default && !out.out_allow && out.n == 1,
	      "the added default wins over the files");
	rules_init(&root);
	store_init(&st);
	plan_merge(&out, &root, &st, &act);
	CHECK(!out.has_default && !out.out_allow && out.n == 0,
	      "with no default anywhere the output is denied");
}

static void test_closures(void) {
	services("HiddenServiceDir /v/sshd\nHiddenServicePort 22\n"
	         "HiddenServiceDir /v/web\nHiddenServicePort 80 10.0.0.5:8080\n"
	         "HiddenServicePort 443 [fe80::1]:443\n"
	         "HiddenServicePort 81 unix:/run/w.sock\n"
	         "HiddenServiceDir /v/copy\nHiddenServicePort 2222 22\n");
	added("closed web\nclosed copy\n");
	CHECK(plan_closures(&cl, &o, &st) == 0 && cl.n == 3,
	      "a closure per closable port of the closed services");
	CHECK(cl.c[0].kind == CLOSE_IPV4 && cl.c[0].port == 8080 &&
	          cl.c[0].addr == inet_addr("10.0.0.5") &&
	          cl.c[1].kind == CLOSE_IPV6 && cl.c[1].port == 443 &&
	          cl.c[2].kind == CLOSE_LOOPBACK && cl.c[2].port == 22,
	      "with the local port they lead to, not the onion one");
	added("closed sshd\nclosed copy\n");
	CHECK(plan_closures(&cl, &o, &st) == 0 && cl.n == 1,
	      "two services to the same local port close it once");
	store_init(&st);
	CHECK(plan_closures(&cl, &o, &st) == 0 && cl.n == 0, "none closed");
}

static void test_list(void) {
	rules_init(&root);
	file("400-sshd.rules", "allow {\n direction = in\n protocol = tcp\n"
	                       " port = 22\n from = 192.168.1.0/24\n}\n");
	file("500-base.rules", "default {\n out = allow\n}\n");
	added("rule 7 allow direction in protocol tcp port 8080 profile 500-casa\n"
	      "rule 8 deny direction out to 10.0.0.5\n"
	      "closed copy\n");
	active_init(&act);
	services("HiddenServiceDir /v/sshd\nHiddenServicePort 22\n"
	         "HiddenServiceDir /v/copy\nHiddenServicePort 2222 22\n"
	         "HiddenServicePort 80 unix:/run/w.sock\n");
	plan_closures(&cl, &o, &st);
	CHECK(listed() == 0 && nlines == 16, "every entry in one line");
	CHECK(line_is(0, "onion sshd port 22 target 127.0.0.1:22 closed yes "
	                 "closable yes") &&
	          line_is(1, "onion copy port 2222 target 127.0.0.1:22 closed yes "
	                     "closable yes") &&
	          line_is(2, "onion copy port 80 target unix:/run/w.sock closed no "
	                     "closable no"),
	      "the onion services first, each port with its local target");
	CHECK(line_is(3, "fixed in accept local") &&
	          line_is(7, "fixed in drop strong-host"),
	      "then the fixed rules of the input");
	CHECK(line_is(8, "root 400-sshd.rules:1 allow direction in interface - "
	                 "protocol tcp port 22 from 192.168.1.0/24 to - profile - "
	                 "active yes"),
	      "the rules of root, with their file and line");
	CHECK(line_is(9, "added 7 allow direction in interface - protocol tcp "
	                 "port 8080 from - to - profile 500-casa active no"),
	      "the added ones, with their id, profile and whether they apply");
	CHECK(line_is(10, "fixed in drop rest") &&
	          line_is(11, "fixed out accept local") &&
	          line_is(13, "fixed out accept established"),
	      "the end of the input and the fixed rules of the output");
	CHECK(line_is(14, "added 8 deny direction out interface - protocol - "
	                  "port - from - to 10.0.0.5 profile - active yes") &&
	          line_is(15, "default out allow origin file"),
	      "the output, and the default last with where it comes from");
	added("default out deny\n");
	listed();
	CHECK(line_is(nlines - 1, "default out deny origin added"),
	      "an added default");
	rules_init(&root);
	store_init(&st);
	listed();
	CHECK(line_is(nlines - 1, "default out deny origin none"),
	      "no default anywhere");
}

int main(void) {
	test_merge();
	test_closures();
	test_list();
	return test_summary();
}
