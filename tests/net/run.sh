#!/bin/sh
cd "$(dirname "$0")/../.." || exit 1

for dep in ip unshare ping; do
	command -v "$dep" >/dev/null || {
		echo "missing dependency: $dep" >&2
		exit 1
	}
done

if [ "$(id -u)" -eq 0 ]; then
	apart="unshare -nm"
elif unshare -rnm --map-auto true 2>/dev/null; then
	apart="unshare -rnm --map-auto"
else
	apart="unshare -Urnm"
	export UNSHARED_USER=1
fi

rc=0
for t in tests/net/t-*.sh; do
	[ -e "$t" ] || continue
	printf '# %s\n' "$t"
	$apart sh -c 'mount -t tmpfs tmpfs /run && exec sh "$1"' sh "$t" || rc=1
done
exit $rc
