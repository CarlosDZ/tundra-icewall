ROOT=$(pwd)
ICEWALL=$ROOT/build/test/tundra-icewall
TALK=$ROOT/build/test/tools/talk
WORK=/run/icewall-test
RULES=$WORK/rules
STATE=$WORK/state
TORRC=$WORK/torrc.d
PEER=peer
PASS=0
FAIL=0
BG=

ok() {
	PASS=$((PASS + 1))
	printf 'ok - %s\n' "$1"
}

not_ok() {
	FAIL=$((FAIL + 1))
	printf 'not ok - %s\n' "$1"
}

check() {
	desc=$1
	shift
	if "$@" >/dev/null 2>&1; then
		ok "$desc"
	else
		not_ok "$desc"
	fi
}

refuse() {
	desc=$1
	shift
	if "$@" >/dev/null 2>&1; then
		not_ok "$desc"
	else
		ok "$desc"
	fi
}

in_peer() {
	ip netns exec "$PEER" "$@"
}

background() {
	"$@" >/dev/null 2>&1 &
	BG="$BG $!"
}

setup() {
	ip link set lo up
	ip netns add "$PEER"
	ip -n "$PEER" link set lo up
	for n in 0 1; do
		ip link add "h$n" type veth peer name "p$n" netns "$PEER"
		ip addr add "10.9$((9 - n)).0.1/24" dev "h$n"
		ip link set "h$n" up
		ip -n "$PEER" addr add "10.9$((9 - n)).0.2/24" dev "p$n"
		ip -n "$PEER" link set "p$n" up
	done
	for f in all default h0 h1; do
		echo 0 >"/proc/sys/net/ipv4/conf/$f/rp_filter"
	done
	mkdir -p "$RULES"
	for port in 22 23 80 81; do
		background "$TALK" listen tcp "$port"
		background in_peer "$TALK" listen tcp "$port"
	done
	for port in 5000 5005 5010 5011 6000; do
		background "$TALK" listen udp "$port"
	done
	background in_peer "$TALK" listen udp 53
	sleep 0.3
}

teardown() {
	for p in $BG; do
		kill "$p" 2>/dev/null
	done
	ip netns del "$PEER" 2>/dev/null
	rm -rf "$WORK"
}

rules() {
	cat >"$RULES/$1.rules"
}

no_rules() {
	rm -f "$RULES"/*.rules
}

load() {
	"$ICEWALL" load "$RULES"
}

state_is() {
	[ "$("$ICEWALL" status)" = "$1" ]
}

peer_tcp() {
	in_peer "$TALK" tcp "$1" "$2"
}

peer_udp() {
	in_peer "$TALK" udp "$1" "$2"
}

host_tcp() {
	"$TALK" tcp "$1" "$2"
}

host_udp() {
	"$TALK" udp "$1" "$2"
}

summary() {
	teardown
	printf '# %d passed, %d failed\n' "$PASS" "$FAIL"
	[ "$FAIL" -eq 0 ]
}

lists() {
	"$ICEWALL" list | grep -qxF "$1"
}

added_ids() {
	"$ICEWALL" list | awk '$1 == "added" { printf "%s ", $2 }'
}
