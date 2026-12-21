#include "onion.c"
#include "rules.c"
#include "test.h"

#include <arpa/inet.h>

static struct onion_set o;
static char err[ONION_ERR_MAX];

static int parse(const char *s) {
	onion_init(&o);
	return onion_parse(&o, s, strlen(s), err);
}

static const struct onion_port *port(int s, int p) { return &o.s[s].ports[p]; }

static int is(int s, int p, enum onion_kind k, unsigned virt,
              const char *target) {
	const struct onion_port *x = port(s, p);
	return x->kind == k && x->virt == virt && strcmp(x->target, target) == 0;
}

int main(void) {
	CHECK(parse("") == 0 && o.n == 0, "no services");
	CHECK(parse("#HiddenServiceDir /var/lib/tor/sshd\n"
	            "#HiddenServicePort 22 127.0.0.1:22\n") == 0 &&
	          o.n == 0,
	      "the stock sshd.conf, commented out");
	CHECK(parse("HiddenServiceDir /var/lib/tor/sshd\n"
	            "HiddenServicePort 22 127.0.0.1:22\n") == 0 &&
	          o.n == 1 && strcmp(o.s[0].name, "sshd") == 0 &&
	          o.s[0].nports == 1 &&
	          is(0, 0, ONION_LOOPBACK, 22, "127.0.0.1:22") &&
	          port(0, 0)->port == 22,
	      "sshd: its name is the last part of its directory");
	CHECK(parse("  hiddenservicedir \"/var/lib/tor/web/\"  # web\n"
	            "\tHiddenServicePort 80\n"
	            "HiddenServicePort 443 8443\n"
	            "HiddenServicePort 8080 10.0.0.5:80 # lan\n"
	            "HiddenServicePort 81 localhost:8081\n") == 0 &&
	          o.n == 1 && strcmp(o.s[0].name, "web") == 0 && o.s[0].nports == 4,
	      "keywords in any case, quotes, slashes and comments");
	CHECK(is(0, 0, ONION_LOOPBACK, 80, "127.0.0.1:80"),
	      "without a target: the same port on 127.0.0.1");
	CHECK(is(0, 1, ONION_LOOPBACK, 443, "127.0.0.1:8443") &&
	          port(0, 1)->port == 8443,
	      "a bare port: on 127.0.0.1");
	CHECK(is(0, 2, ONION_IPV4, 8080, "10.0.0.5:80") &&
	          port(0, 2)->addr == inet_addr("10.0.0.5"),
	      "another address");
	CHECK(is(0, 3, ONION_LOOPBACK, 81, "127.0.0.1:8081"),
	      "localhost is loopback");

	CHECK(parse("HiddenServiceDir /x/a\n"
	            "HiddenServicePort 22 127.0.0.2\n"
	            "HiddenServicePort 23 0.0.0.0:23\n"
	            "HiddenServicePort 24 [::1]:24\n"
	            "HiddenServicePort 25 [fe80::1]:25\n") == 0 &&
	          is(0, 0, ONION_LOOPBACK, 22, "127.0.0.2:22") &&
	          is(0, 1, ONION_LOOPBACK, 23, "0.0.0.0:23") &&
	          is(0, 2, ONION_LOOPBACK, 24, "[::1]:24") &&
	          is(0, 3, ONION_IPV6, 25, "[fe80::1]:25"),
	      "all of 127/8, 0.0.0.0 and ::1 are loopback");

	CHECK(parse("HiddenServiceDir /x/a\n"
	            "HiddenServicePort 80 unix:/run/web.sock\n"
	            "HiddenServicePort 81 web.lan:80\n"
	            "HiddenServicePort 82 localhost\n"
	            "HiddenServicePort 83 70000\n"
	            "HiddenServicePort http 80\n") == 0 &&
	          o.s[0].nports == 5,
	      "targets the firewall cannot close are kept");
	CHECK(is(0, 0, ONION_UNIX, 80, "unix:/run/web.sock") &&
	          !onion_closable(port(0, 0)),
	      "a unix socket");
	CHECK(is(0, 1, ONION_HOST, 81, "web.lan:80") && !onion_closable(port(0, 1)),
	      "a host name");
	CHECK(port(0, 2)->kind == ONION_INVALID &&
	          port(0, 3)->kind == ONION_INVALID &&
	          port(0, 4)->kind == ONION_INVALID && port(0, 4)->virt == 0 &&
	          !onion_closable(port(0, 4)),
	      "and what tor would not take");

	CHECK(parse("HiddenServiceDir /x/a\nHiddenServicePort 1\n"
	            "HiddenServiceDir /x/b\nHiddenServicePort 2\n"
	            "HiddenServicePort 3\n") == 0 &&
	          o.n == 2 && o.s[0].nports == 1 && o.s[1].nports == 2,
	      "each port belongs to the directory before it");
	onion_init(&o);
	const char *one = "HiddenServiceDir /x/a\n";
	const char *two = "HiddenServicePort 22\n";
	CHECK(onion_parse(&o, one, strlen(one), err) == 0 &&
	          onion_parse(&o, two, strlen(two), err) == 0 && o.n == 1 &&
	          o.s[0].nports == 1,
	      "also across files, as tor reads them");
	CHECK(parse("HiddenServicePort 22\n") == 0 && o.n == 0,
	      "a port before any directory: tor does not start");
	CHECK(parse("HiddenServiceDir /x/a\nHiddenServicePort 22 \\\n"
	            "  127.0.0.1:2222\n") == 0 &&
	          is(0, 0, ONION_LOOPBACK, 22, "127.0.0.1:2222"),
	      "a line continued with a backslash");
	CHECK(parse("HiddenServiceDir /var/lib/tor/my site\n") == 0 &&
	          strcmp(o.s[0].name, "my%20site") == 0 &&
	          onion_find(&o, "my%20site") == 0 && onion_find(&o, "x") < 0,
	      "a name outside letters, digits, . _ and - is encoded");
	CHECK(parse("HiddenServiceDir /var/lib/tor/-x\n") == 0 &&
	          strcmp(o.s[0].name, "%2Dx") == 0,
	      "a leading - is encoded: - alone means no value");
	CHECK(parse("HiddenServiceDirectory /x\nHiddenServicePortal 1\n") == 0 &&
	          o.n == 0,
	      "other keywords are not taken");
	static const char nul[] = "HiddenServiceDir /x/a\nHiddenServicePort 1\0\n";
	onion_init(&o);
	CHECK(onion_parse(&o, nul, sizeof(nul) - 1, err) < 0 &&
	          strstr(err, "a NUL byte"),
	      "a NUL byte");
	return test_summary();
}
