# tundra-icewall

Firewall of Tundra OS, works on any Linux with `nf_tables`. It reads rules from
text files with a closed vocabulary and loads them into the kernel over
netlink, by itself: no `nft`, libnftnl or libmnl.

It is a mechanism, not a guardian: it loads what the files and its commands
say and exits.

## Requirements

- Linux with `nf_tables`, conntrack and the `fib` expression
  (`CONFIG_NF_TABLES_INET`, `CONFIG_NFT_CT`, `CONFIG_NFT_FIB_INET`).
- libseccomp and tundra-libconf. A checkout of tundra-libconf next to this one,
  built, is used instead of an installed one.
- `CAP_NET_ADMIN` for every command but `check` and `list`.

## Usage

```
tundra-icewall check [directory]
tundra-icewall load [directory]
tundra-icewall boot [directory]
tundra-icewall lockdown
tundra-icewall tor on|off [directory]
tundra-icewall status
tundra-icewall list
tundra-icewall add allow|deny <key> <value>...
tundra-icewall replace <id> allow|deny <key> <value>...
tundra-icewall remove <id>
tundra-icewall move <id> <position>
tundra-icewall default out allow|deny|file
tundra-icewall onion close|open <service>
tundra-icewall active [profile]...
tundra-icewall rename <old> <new> [<old> <new>]...
tundra-icewall forget <profile>...
tundra-icewall --version
```

| Command | What it does |
|---------|--------------|
| `check` | Validates the rule files without touching the kernel. Needs no privileges |
| `load` | Validates everything and, only if it is right, replaces the policy in one transaction. On any failure the policy in the kernel stays as it was |
| `boot` | As `load`, but a failure loads the lockdown: at boot there is no earlier policy to keep |
| `lockdown` | Loads the lockdown: only local traffic, in and out |
| `tor on` | Loads the tor mode, whatever is loaded |
| `tor off` | Leaves the tor mode for the policy of the files, as `load`; if they fail, the tor mode stays |
| `status` | Prints `policy`, `lockdown`, `tor` or `none`, read from the kernel |
| `list` | Prints every entry of the policy in the order it applies, one per line. Needs no privileges and does not read the kernel |
| `add` | Adds a rule after the added ones of its direction and prints `added <id>` |
| `replace` | Replaces an added rule whole, keeping its id and place |
| `remove` | Removes an added rule |
| `move` | Moves an added rule to a position among the added rules of its direction, from 1 |
| `default out` | Sets the default of the output over the one of the files; `file` goes back to the files |
| `onion close`, `onion open` | Cuts or lets through what tor delivers to an onion service |
| `active` | Replaces the set of active profiles; with none, no profile is active |
| `rename` | Renames profiles in the added rules and the active set, every pair at once |
| `forget` | Removes the added rules of those profiles |

The directory is `/etc/tundra/icewall` unless one is given. There is no command
that takes the firewall away.

Every command that changes something reloads as `load` does, and keeps tor
mode. `add`, `replace`, `remove`, `move`, `default` and `onion` are saved only
when the policy with them is loaded; otherwise nothing changes. `active`,
`rename` and `forget` record what the caller already did, and are saved even
when the policy cannot be loaded. Who may run what is up to the caller:
tundra-networkd runs them (ADR-060).

## Rule files

`/etc/tundra/icewall/*.rules`, read in lexicographic order, in the configuration
grammar of Tundra (tundra-libconf). `500-base.rules` is the stock policy;
`000-template.rules` documents every key and is never loaded.

```
default {
	out = allow
}

allow {
	direction = in
	interface = enp0s31f6
	protocol = tcp
	port = 22, 8000-8100
	from = 192.168.1.0/24
}
```

| Block | |
|-------|-|
| `default` | Once at most, in any file: `out = allow` or `out = deny`. Without it the output is denied. The input is not configurable |
| `allow`, `deny` | A rule. The first one that matches wins, in the order of the files |

| Key | Value | |
|-----|-------|-|
| `direction` | `in` or `out` | Required |
| `interface` | An interface name | Any, without it |
| `protocol` | `tcp`, `udp`, `icmp` or a list | Any, without it |
| `port` | Destination port: a number, a list, a range, or a mix (`22, 8000-8100`) | Only with `tcp` and `udp`; up to 16 |
| `from` | Source: an IPv4 address or network | An address with bits outside its prefix is refused |
| `to` | Destination: an IPv4 address or network | |

Any other block, key or value is an error of the whole load, reported with its
file and line. Limits: 128 files, 256 rules, and 1024 kernel rules with the
added ones (a rule becomes one per protocol and port range).

## Added rules

`add` and `replace` take the keys of the files as pairs, lists without spaces,
and one more, `profile`:

```
tundra-icewall add allow direction in protocol tcp port 22,8000-8100 profile 500-casa
```

| | |
|-|-|
| Place | After every rule of the files: the first rule that matches wins, so no added rule goes over one of root |
| `profile` | A name of `[A-Za-z0-9._-]`, up to 64 bytes. The rule applies only while that profile is active; without it, always |
| Id | A number given once and never again |
| Limit | 256 added rules |

When `add` or `replace` refuse a rule because of a key, the first line of the
error names it: `key <key> <reason>`. With two keys, it names the one to change.

```
key port invalid port: x
key from has bits outside its prefix: 10.0.0.1/8
key direction missing
key foo unknown key
key port requires protocol tcp or udp
```

They are kept in `/var/lib/tundra-icewall/added`, written whole and in one
rename; the active profiles in `/run/tundra/icewall/active`, gone at boot.

## Listing

`list` prints, in the order they apply, the onion services, the input and the
output. A field without value is `-`; new fields go at the end of the line. A
value never starts with `-`: in the names of services and files, and in
`interface` and `profile`, a leading `-` is `%2D`, and a `%` of an interface is
`%25`.

```
onion sshd port 22 target 127.0.0.1:22 closed no closable yes
fixed in accept local
fixed in drop ipv6
fixed in drop invalid
fixed in accept replies
fixed in drop strong-host
root 400-sshd.rules:3 allow direction in interface - protocol tcp port 22 from 192.168.1.0/24 to - profile - active yes
added 7 allow direction in interface - protocol tcp port 8080 from - to - profile 500-casa active no
fixed in drop rest
fixed out accept local
fixed out drop ipv6
fixed out accept established
added 8 deny direction out interface - protocol - port - from - to 10.0.0.5 profile - active yes
default out deny origin added
```

| Line | |
|------|-|
| `onion` | A port of an onion service: its name, its onion port, the local target, whether it is closed and whether it can be |
| `fixed` | A rule of icewall itself: direction, verdict and what it is |
| `root` | A rule of the files, with its file and line |
| `added` | An added rule, with its id and whether it applies now |
| `default` | The default of the output, from `added`, the `file` or `none` (denied) |

In tor mode the rules of the files and the added ones do not apply; `list`
does not say it, `status` does.

## Onion services

The onion services are those of `/etc/tor/torrc.d/*.conf`, as tor reads them:
each `HiddenServiceDir` is a service, named after its last part, and each
`HiddenServicePort` a port of it. A name outside `[A-Za-z0-9._-]`, or that
starts with `-`, is percent-encoded, and `onion` takes it as listed. Opening and closing do not touch tor: the service stays
published.

Closing a service cuts what tor delivers to its local targets, in tor mode too:
before everything else in the output, a packet of user `tor` to one of them is
dropped. A local program that uses the same port is not cut.

| Target | Cut by |
|--------|--------|
| `127.0.0.0/8`, `0.0.0.0`, `localhost` or `[::1]` | `oifname lo`, user `tor` and the TCP port |
| Another IPv4 address | That address, user `tor` and the TCP port |
| Another IPv6 address | IPv6, user `tor` and the TCP port |
| `unix:`, a host name or what tor would refuse | Not closable: `onion close` exits with `1` |

Two services that lead to the same local port close together. A closed service
taken out of tor stays closed, and comes back closed.

## Fixed rules

Always loaded before the rules of the files, which cannot change them:

| Chain | In order |
|-------|----------|
| Input | Local traffic accepted · IPv6 dropped · invalid connections dropped · replies to connections of this host accepted · a packet for the address of another interface dropped (strong host model) · rules · added rules · drop |
| Output | Closed onion services dropped · local traffic accepted · IPv6 dropped · established connections accepted · rules · added rules · `default out` |
| Forward | Drop |

Everything lives in one table, `inet tundra-icewall`, destroyed and created in
the same transaction: no packet sees half a policy.

With the stock policy the host does not answer to ping. With `out = deny`, DHCP
still gets its first lease (tundra-dhcpc uses a packet socket, below the
firewall) but needs a rule to renew it: the template has it.

## Tor mode

Everything leaves through tor, which runs as user `tor`. The rules of the files
do not apply, and neither does the output rule for established connections:
what was open outside tor is cut. `load` and `boot` keep the mode, and only
check the files; with wrong files, `boot` keeps it too.

| Chain | In order |
|-------|----------|
| Input | The fixed rules · drop |
| Output | Closed onion services dropped · local traffic accepted · what the redirect sent to loopback accepted · IPv6 dropped · users `tor` and `tundra-network` accepted · drop |
| `tor` (nat, before the output) | Local traffic and users `tor` and `tundra-network` untouched · DNS (UDP 53) to `127.0.0.1:5353` · any other TCP to `127.0.0.1:9040` |

`tundra-network` is tundra-networkd and its children: DHCP and the pluggable
transports of tor. No other UDP and no ICMP go out.

## Exit status

| Code | Meaning |
|------|---------|
| `0` | Done |
| `1` | The kernel or the system failed: no privileges, a directory that cannot be read, a transaction refused |
| `2` | Invalid usage or rule files |

After a `boot` that exits with `1` or `2`, the lockdown is loaded.

## Service

`tundra-icewall.service` runs `boot` before `network-pre.target` and `load` on
reload. A unit that requires it, as tundra-networkd does, does not start when
`boot` fails.

The unit that runs the commands that change something needs
`/var/lib/tundra-icewall` writable by its user: tundra-networkd's has
`StateDirectory=tundra-icewall`.

## Privileges

It reads the files, opens its netlink socket, keeps only `CAP_NET_ADMIN` and
loads a seccomp filter that leaves that socket and the two output streams;
only then it sends anything to the kernel. A change of the added rules is
written to a temporary file before that, and the filter also leaves the rename
of that file inside its directory, once the kernel takes the policy. `check`
and `list` drop every capability.

The package marks the binary with `setcap cap_net_admin+ei`, from the xbps
`INSTALL` script at the root of this repository (`make install` does not set
it): the capability only becomes active for a caller that carries
`CAP_NET_ADMIN` as inheritable, tundra-networkd, which runs `tor on|off`
(ADR-031). Any other user gets a binary without privileges.

## Building

```
make
make install
```

| Variable | Default |
|----------|---------|
| `TUNDRA_ICEWALL_DIR` | `/etc/tundra/icewall` |
| `TUNDRA_ICEWALL_STATE_DIR` | `/var/lib/tundra-icewall` |
| `TUNDRA_ICEWALL_RUN_DIR` | `/run/tundra/icewall` |
| `TUNDRA_ICEWALL_TOR_DIR` | `/etc/tor/torrc.d` |
| `PREFIX` | `/usr` |
| `SYSCONFDIR` | `/etc` |

## Tests

```
make check-unit
make check
```

`check-unit` runs the unit tests with ASan and UBSan. `check` adds the
integration tests: each one gets its own network namespaces, loads policies
into the kernel and sends real TCP, UDP and ICMP traffic between two of them.
As root they use plain namespaces; as a user, a user namespace, with the
subordinate IDs of the user when `unshare --map-auto` works. Where `nft` is
installed, one test reads the kernel back with it and compares, as an
independent check of what was written.

## Currently unsupported

- IPv6 rules: IPv6 is dropped whole.
- ICMP types, source ports, logging and counters.
- Changing the policy without replacing it whole: every change reloads it.

## License

GPL-3.0-or-later.
