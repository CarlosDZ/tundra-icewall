. "$(dirname "$0")/lib.sh"

setup
rules 500-base <<END
default {
	out = allow
}
deny {
	direction = in
	protocol = tcp
	port = 22
}
END
check "load" load
check "no added rules at first" [ -z "$(added_ids)" ]

"$ICEWALL" add allow direction in protocol tcp port 22 >"$WORK/out"
check "add exits with 0" [ $? -eq 0 ]
check "and prints the new id" grep -qx "added 1" "$WORK/out"
refuse "an added allow does not beat a deny of root" peer_tcp 10.99.0.1 22
check "add an allow for another port" "$ICEWALL" add allow direction in protocol tcp port 23
check "which opens it at once" peer_tcp 10.99.0.1 23
check "list shows it after the rules of root" lists "added 2 allow direction in interface - protocol tcp port 23 from - to - profile - active yes"
check "and the root rule with its file and line" lists "root 500-base.rules:4 deny direction in interface - protocol tcp port 22 from - to - profile - active yes"
check "load keeps the added rules" load
check "the port stays open" peer_tcp 10.99.0.1 23
check "boot too" "$ICEWALL" boot "$RULES"
check "open after boot" peer_tcp 10.99.0.1 23

check "remove" "$ICEWALL" remove 2
refuse "closes it again" peer_tcp 10.99.0.1 23
"$ICEWALL" remove 2 >/dev/null 2>&1
check "removing it twice exits with 2" [ $? -eq 2 ]
"$ICEWALL" add allow direction sideways >/dev/null 2>&1
check "an invalid rule exits with 2" [ $? -eq 2 ]
"$ICEWALL" add allow direction in colour red >/dev/null 2>"$WORK/err"
check "and so does an unknown key" [ $? -eq 2 ]
check "whose error starts with the key" [ "$(head -n 1 "$WORK/err")" = "key colour unknown key" ]
"$ICEWALL" replace 1 allow direction in protocol tcp port x >/dev/null 2>"$WORK/err"
check "also in replace" [ "$(head -n 1 "$WORK/err")" = "key port invalid port: x" ]
check "neither is saved" [ "$(grep -c '^rule ' "$STATE/added")" -eq 1 ]

"$ICEWALL" add deny direction in protocol tcp port 80 from 10.99.0.2 >/dev/null
"$ICEWALL" add allow direction in protocol tcp port 80 >/dev/null
refuse "the first added rule that matches wins" peer_tcp 10.99.0.1 80
check "the allow serves the rest" peer_tcp 10.98.0.1 80
check "move the allow first" "$ICEWALL" move 4 1
check "now the allow wins" peer_tcp 10.99.0.1 80
check "list follows the order" [ "$(added_ids)" = "4 1 3 " ]
"$ICEWALL" move 4 9 >/dev/null 2>&1
check "a position beyond the rules of its way exits with 2" [ $? -eq 2 ]
check "replace the allow with a deny" "$ICEWALL" replace 4 deny direction in protocol tcp port 80
refuse "it applies in the same place" peer_tcp 10.98.0.1 80
check "and keeps its id and place" [ "$(added_ids)" = "4 1 3 " ]
"$ICEWALL" remove 3 >/dev/null
"$ICEWALL" remove 4 >/dev/null

"$ICEWALL" add allow direction in protocol tcp port 81 profile 500-casa >/dev/null
refuse "a rule of a profile that is not active does not apply" peer_tcp 10.99.0.1 81
check "list says it is not active" lists "added 5 allow direction in interface - protocol tcp port 81 from - to - profile 500-casa active no"
check "the profile becomes active" "$ICEWALL" active 500-casa 100-cafe
check "and its rule applies" peer_tcp 10.99.0.1 81
check "list says so" lists "added 5 allow direction in interface - protocol tcp port 81 from - to - profile 500-casa active yes"
check "load keeps the active profiles" load
check "the rule still applies" peer_tcp 10.99.0.1 81
check "rename the profile" "$ICEWALL" rename 500-casa 300-casa
check "the rule goes with it" lists "added 5 allow direction in interface - protocol tcp port 81 from - to - profile 300-casa active yes"
check "and still applies" peer_tcp 10.99.0.1 81
check "no profile active" "$ICEWALL" active
refuse "the rule no longer applies" peer_tcp 10.99.0.1 81
check "active again" "$ICEWALL" active 300-casa
check "forget the profile" "$ICEWALL" forget 300-casa
refuse "its rules are gone" peer_tcp 10.99.0.1 81
check "from the list too" [ "$(added_ids)" = "1 " ]
"$ICEWALL" add allow direction in interface -x protocol tcp port 81 profile -p >/dev/null
check "a leading - in interface and profile is listed as %2D" lists "added 6 allow direction in interface %2Dx protocol tcp port 81 from - to - profile %2Dp active no"
"$ICEWALL" remove 6 >/dev/null
"$ICEWALL" active ../etc >/dev/null 2>&1
check "an invalid profile exits with 2" [ $? -eq 2 ]

check "default out deny" "$ICEWALL" default out deny
refuse "closes the output, over the file" host_tcp 10.99.0.2 80
check "list says where the default comes from" lists "default out deny origin added"
check "default out allow" "$ICEWALL" default out allow
check "opens it" host_tcp 10.99.0.2 80
check "default out file" "$ICEWALL" default out file
check "back to the file" lists "default out allow origin file"
check "still open" host_tcp 10.99.0.2 80
"$ICEWALL" default in deny >/dev/null 2>&1
check "the input has no default" [ $? -eq 2 ]

rules 900-broken <<END
allow {
	direction = sideways
}
END
"$ICEWALL" add allow direction in protocol tcp port 23 >/dev/null 2>"$WORK/err"
check "with a wrong file of root, add exits with 2" [ $? -eq 2 ]
check "and says nothing changes" grep -q "nothing is changed" "$WORK/err"
check "nothing is saved" [ "$(grep -c '^rule ' "$STATE/added")" -eq 1 ]
"$ICEWALL" active 500-casa >/dev/null 2>"$WORK/err"
check "active still saves with a wrong file, and exits with 2" [ $? -eq 2 ]
check "and says so" grep -q "saved; the policy in the kernel is left as it was" "$WORK/err"
rm -f "$RULES/900-broken.rules"
check "and it is saved" grep -qx 500-casa "$WORK/run/active"

check "tor on" "$ICEWALL" tor on
"$ICEWALL" add allow direction in protocol tcp port 23 >"$WORK/out"
check "in tor mode add is saved" lists "added 7 allow direction in interface - protocol tcp port 23 from - to - profile - active yes"
check "and tor mode stays" state_is tor
check "and says so" grep -q "tor mode on; the rules apply when it goes off" "$WORK/out"
refuse "the rule does not apply in tor mode" peer_tcp 10.99.0.1 23
check "tor off" "$ICEWALL" tor off "$RULES"
check "the rule applies" peer_tcp 10.99.0.1 23

printf 'rule 1 allow direction sideways\n' >"$STATE/added"
"$ICEWALL" load >/dev/null 2>"$WORK/err"
check "a broken store fails the load with 2" [ $? -eq 2 ]
check "naming the store and the line" grep -q "state/added: line 1: key direction must be in or out" "$WORK/err"
"$ICEWALL" boot "$RULES" >/dev/null 2>&1
check "and boot loads the lockdown" state_is lockdown
"$ICEWALL" tor on >/dev/null 2>&1
check "tor on refuses to load without it" [ $? -eq 2 ]
check "and leaves the lockdown" state_is lockdown
rm -f "$STATE/added"
check "without a store, boot is fine" "$ICEWALL" boot "$RULES"

if command -v nft >/dev/null; then
	rules 500-base <<END
default {
	out = allow
}
allow {
	direction = in
	protocol = tcp
	port = 22
}
END
	"$ICEWALL" add deny direction in protocol tcp port 22 from 10.99.0.2 >/dev/null
	"$ICEWALL" add allow direction out interface h1 protocol udp port 53 profile 500-casa >/dev/null
	"$ICEWALL" active 500-casa >/dev/null
	nft list chain inet tundra-icewall input | sed -n '/jump strong/,$p' >"$WORK/got"
	nft list chain inet tundra-icewall output | grep -v '^table\|^}' | sed -n '/established/,/^\t}/p' >>"$WORK/got"
	cat >"$WORK/want" <<END
		jump strong
		tcp dport 22 accept
		ip saddr 10.99.0.2 tcp dport 22 drop
	}
}
		ct state established,related accept
		oifname "h1" udp dport 53 accept
		accept
	}
END
	if diff -u "$WORK/want" "$WORK/got" >"$WORK/diff"; then
		ok "nft reads the added rules after those of root"
	else
		not_ok "nft reads the added rules after those of root"
		sed 's/^/#   /' "$WORK/diff"
	fi
else
	echo "# skip: no nft here to read the kernel back"
fi
summary
