. "$(dirname "$0")/lib.sh"

GONE=10.99.0.9

setup
background "$TALK" listen tcp 9040
background "$TALK" listen udp 5353 127.0.0.1
background in_peer "$TALK" listen udp 6000
sleep 0.3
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
check "load" load
check "the rules let in ssh" peer_tcp 10.99.0.1 22
check "and out any UDP" host_udp 10.99.0.2 6000
refuse "a host that is not there does not answer" host_tcp "$GONE" 80

check "tor on" "$ICEWALL" tor on
check "status says tor" state_is tor
check "TCP to anywhere reaches the local TransPort" host_tcp "$GONE" 80
check "DNS to anywhere reaches the local DNSPort" host_udp "$GONE" 53
refuse "other UDP does not go out" host_udp 10.99.0.2 6000
refuse "nor ICMP" ping -c 1 -W 1 10.99.0.2
refuse "the rules of the files do not apply: ssh stays out" peer_tcp 10.99.0.1 22
check "local traffic is not redirected" host_tcp 127.0.0.1 22

check "load keeps tor mode" load
check "status still says tor" state_is tor
rules 900-broken <<END
allow {
	direction = sideways
}
END
"$ICEWALL" boot "$RULES" >/dev/null 2>"$WORK/err"
check "boot with a wrong file exits with 2" [ $? -eq 2 ]
check "but keeps tor mode, which needs no file" state_is tor
check "and says so" grep -q "tor mode stays; the rules apply when it goes off" "$WORK/err"
"$ICEWALL" tor off "$RULES" >/dev/null 2>"$WORK/err"
check "tor off with a wrong file exits with 2" [ $? -eq 2 ]
check "and tor mode stays" state_is tor
rm -f "$RULES/900-broken.rules"

check "tor off" "$ICEWALL" tor off "$RULES"
check "status says policy" state_is policy
check "the rules apply again" peer_tcp 10.99.0.1 22
check "UDP goes out again" host_udp 10.99.0.2 6000
check "tor off again is not an error" "$ICEWALL" tor off "$RULES"
"$ICEWALL" tor sideways >/dev/null 2>&1
check "tor without on or off is a usage error" [ $? -eq 2 ]
"$ICEWALL" tor >/dev/null 2>&1
check "and so is tor alone" [ $? -eq 2 ]

check "lockdown" "$ICEWALL" lockdown
check "tor on from a lockdown" "$ICEWALL" tor on
check "is tor mode" state_is tor

if [ -z "$UNSHARED_USER" ] && command -v setpriv >/dev/null; then
	as() {
		setpriv --reuid="$1" --regid="$1" --clear-groups "$TALK" "$2" "$3" "$4"
	}
	check "the tor user goes out directly" as nobody udp 10.99.0.2 6000
	check "and so does the network user" as daemon udp 10.99.0.2 6000
	refuse "but no one else" as bin udp 10.99.0.2 6000
	refuse "not even root" host_udp 10.99.0.2 6000
else
	echo "# skip: the users that go out directly need more than one uid"
fi

if command -v nft >/dev/null; then
	nft list chain inet tundra-icewall tor >"$WORK/got"
	cat >"$WORK/want" <<END
table inet tundra-icewall {
	chain tor {
		type nat hook output priority dstnat; policy accept;
		oifname "lo" accept
		meta skuid $(id -u nobody) accept
		meta skuid $(id -u daemon) accept
		meta nfproto ipv4 udp dport 53 redirect to :5353
		meta nfproto ipv4 meta l4proto tcp redirect to :9040
	}
}
END
	if diff -u "$WORK/want" "$WORK/got" >"$WORK/diff"; then
		ok "nft reads from the kernel the redirect that was written"
	else
		not_ok "nft reads from the kernel the redirect that was written"
		sed 's/^/#   /' "$WORK/diff"
	fi
else
	echo "# skip: no nft here to read the kernel back"
fi
summary
