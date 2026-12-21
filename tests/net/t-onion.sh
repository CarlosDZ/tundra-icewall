. "$(dirname "$0")/lib.sh"

setup
mkdir -p "$TORRC"
rules 500-base <<END
default {
	out = allow
}
END
cat >"$TORRC/sshd.conf" <<END
HiddenServiceDir /var/lib/tor/sshd
HiddenServicePort 22 127.0.0.1:22
END
cat >"$TORRC/web.conf" <<END
HiddenServiceDir /var/lib/tor/web
HiddenServicePort 80 10.99.0.2:80
HiddenServicePort 81 unix:/run/web.sock
END
cat >"$TORRC/lan.conf" <<END
HiddenServiceDir /var/lib/tor/lan
HiddenServicePort 8080 10.99.0.2:81
END
cat >"$TORRC/dash.conf" <<END
HiddenServiceDir /var/lib/tor/-x
HiddenServicePort 99
END
cat >"$TORRC/off.conf" <<END
#HiddenServiceDir /var/lib/tor/off
#HiddenServicePort 23
END
check "load" load
check "list shows each port of the onion services" lists "onion sshd port 22 target 127.0.0.1:22 closed no closable yes"
check "with the local address it leads to" lists "onion lan port 8080 target 10.99.0.2:81 closed no closable yes"
check "and a unix socket as it is" lists "onion web port 81 target unix:/run/web.sock closed no closable no"
check "a name that starts with - starts with %2D" lists "onion %2Dx port 99 target 127.0.0.1:99 closed no closable yes"
check "and is closed by that name" "$ICEWALL" onion close %2Dx
check "list says so" lists "onion %2Dx port 99 target 127.0.0.1:99 closed yes closable yes"
check "and opened" "$ICEWALL" onion open %2Dx
check "those commented out are not there" [ -z "$("$ICEWALL" list | grep '^onion off')" ]

"$ICEWALL" onion close web >/dev/null 2>"$WORK/err"
check "a service with a unix socket cannot be closed, and exits with 1" [ $? -eq 1 ]
check "which it says" grep -q "web cannot be closed: it leads to unix:/run/web.sock" "$WORK/err"
"$ICEWALL" onion close nothing >/dev/null 2>&1
check "an unknown service exits with 2" [ $? -eq 2 ]
"$ICEWALL" onion open nothing >/dev/null 2>&1
check "also to open it" [ $? -eq 2 ]
"$ICEWALL" onion shut sshd >/dev/null 2>&1
check "only close and open" [ $? -eq 2 ]

check "onion close" "$ICEWALL" onion close sshd
check "list says it is closed" lists "onion sshd port 22 target 127.0.0.1:22 closed yes closable yes"
check "close lan" "$ICEWALL" onion close lan

if [ -z "$UNSHARED_USER" ] && command -v setpriv >/dev/null; then
	as_tor() {
		setpriv --reuid=nobody --regid=nobody --clear-groups "$TALK" tcp "$1" "$2"
	}
	refuse "what tor delivers to a closed service is cut" as_tor 127.0.0.1 22
	check "a local program still reaches that port" host_tcp 127.0.0.1 22
	check "tor still reaches other local ports" as_tor 127.0.0.1 23
	refuse "and a closed service on another host is cut too" as_tor 10.99.0.2 81
	check "only at its port" as_tor 10.99.0.2 80
	check "where others still go" host_tcp 10.99.0.2 81
	check "load keeps them closed" load
	refuse "closed after load" as_tor 127.0.0.1 22
	check "tor on" "$ICEWALL" tor on
	refuse "closed in tor mode" as_tor 127.0.0.1 22
	check "a local program in tor mode still reaches it" host_tcp 127.0.0.1 22
	check "open in tor mode" "$ICEWALL" onion open sshd
	check "and tor reaches it again" as_tor 127.0.0.1 22
	check "close in tor mode" "$ICEWALL" onion close sshd
	refuse "cut again" as_tor 127.0.0.1 22
	check "tor off" "$ICEWALL" tor off "$RULES"
	refuse "still closed" as_tor 127.0.0.1 22
	check "open" "$ICEWALL" onion open sshd
	check "tor reaches it" as_tor 127.0.0.1 22
	check "close it again" "$ICEWALL" onion close sshd
else
	echo "# skip: the tor user needs more than one uid"
fi

if command -v nft >/dev/null; then
	nft list chain inet tundra-icewall output | sed -n '4,6p' >"$WORK/got"
	cat >"$WORK/want" <<END
		meta skuid $(id -u nobody) ip daddr 10.99.0.2 tcp dport 81 drop
		oifname "lo" meta skuid $(id -u nobody) tcp dport 22 drop
		oifname "lo" accept
END
	if diff -u "$WORK/want" "$WORK/got" >"$WORK/diff"; then
		ok "nft reads the closures first, before the local traffic"
	else
		not_ok "nft reads the closures first, before the local traffic"
		sed 's/^/#   /' "$WORK/diff"
	fi
else
	echo "# skip: no nft here to read the kernel back"
fi

sed -i 's/^Hidden/#Hidden/' "$TORRC/lan.conf"
check "a closed service taken out of tor" load
check "is no longer listed" [ -z "$("$ICEWALL" list | grep '^onion lan')" ]
check "but can still be opened" "$ICEWALL" onion open lan
check "and is gone from the state" [ -z "$(grep '^closed lan' "$STATE/added")" ]
check "sshd is still closed" grep -qx "closed sshd" "$STATE/added"
summary
