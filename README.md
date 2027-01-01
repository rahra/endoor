# Endoor

**Update 2026/12/30:** You may have a look at my new network monitoring service [NetLurk](https://github.com/rahra/netlurk) which interfaces with **Endoor**. It allows for a multi-network observation and lets you manage the devices in a modern UI.

## Table of Contents

1. **Endoor**
   1. Table of Contents
   1. Description
1. **How to use Endoor for Pentesting and Infiltration**
   1. Preparation
   1. Starting Endoor
1. **How to use Endoor as a Network Monitor**
1. **API**
1. **Command Line**
1. **How Endoor Captures Network Addresses**
   1. Endoor Address Types and Type Numbers
   1. Endoor Address Hierarchy

## Description

Endoor is a powerful penetration testing tool which supports network
reconnaissance and network infiltration.  Endoor is intended to be run on a
small device with 2 Ethernet interfaces, such as a Raspberry Pi, and shall be
plugged in between the victim's network and a node of the network (e.g. a
computer or printer).  Endoor transparently switches all frames back and forth
between its 2 network interfaces.  After a learning phase you can access the
network. Endoor transparently reuses the MAC address and the IP address of the
victim's node thereby being almost undetectable and bypassing L2 protection
mechanisms such as MAC filtering or 802.1x authentication.

Endoor can also be used just as a passive network monitor to collect addresses
from the network. These could then be pulled by a remote service by using its
tiny HTTP API (see below).

The following diagram depicts its general use-case.

```
                        outside           inside
                       interface         interface
                           |                 |
( victim's network ) <----> ( Endoor device ) <----> ( victim's node )
                                    ^
                                    |
                           ( mobile network )
                                    |
                                    |
                               ( attacker )
```

# How to use Endoor for Pentesting and Infiltration

As already said it is intended to be installed on a small device (the endoor
device) on which endoor is run. The endoor device must have 2 Ethernet
interfaces and any 3rd interface through which you (the pentester) can access
the device. In real scenarios this most probably will be through a mobile
network but in lab environments you could access it through Wifi as well.

Once setup properly (see **Preparation** below) just connect it in between a
computer (or other device) and the uplink. Then ssh to it through your access
network and attack ;)

## Preparation

The 2 network interfaces are called "inside" and "outside" interface where
inside is the interface to the node and outside is the interface to the network
(see diagram above).

First of all **you have to disable** _generic receive offloading_ (GRO) and
_large receive offloading_ (LRO) on both interfaces. This is a hardware feature
to speed up network throughput but in this case it will cause packet drops
because Endoor processes and forwards frames in software. At some time I'll
probably implement it directly into Endoor. It is done with the `ethtool`:

```shell
ethtool -K eth0 gro off
ethtool -K eth0 lro off
ethtool -K eth1 gro off
ethtool -K eth1 lro off
```

These 2 network interfaces shoud be completely unconfigured and silent. That
means set it up in such a way that there are no IP addresses configured and the
DHCP client has to be disabled (otherwise the Endoor device may reveal itself).

If you use a Raspberry Pi, edit the file `/etc/dhcpcd.conf` and add the
following 2 lines (assuming eth0 and eth1 are the inside and the outside
interface):
```shell
denyinterfaces eth0
denyinterfaces eth1
```

I also suggest to disable any service except sshd. Disable IPV6
auto-configuration and do not accept router advertisements. This is necessary to
not reveal your device (see `files/osprep` of the source package).
```shell
sysctl -w net.ipv4.conf.all.forwarding=0
sysctl -w net.ipv6.conf.all.forwarding=0
sysctl -w net.ipv6.conf.eth0.autoconf=0
sysctl -w net.ipv6.conf.eth1.accept_ra=0
```

In a next step copy the endoor package to it, unpack, compile, and install it.
```shell
tar xfz endoor-1.0.tar.gz
cd endoor-1.0
./configure
make
sudo make install
```

## Starting Endoor

You can now start endoor directly on the command line:
```shell
endoor -i eth0 -o eth1
```

It will immediately start to forward frames and will open a command line
interface. The command line is mainly for debugging. Use `help` to get a list
of commands.

Endoor will learn addresses from the network and tries to find the client's IP
address and MAC address as well as the MAC address of the router in the
network. Once found, it will open and configure a tunnel device (tun0).
The victim's device's IP address will be set locally on the tunnel device.

*Note:* Please note that the router detection is not very robust yet. You may
find the router's MAC address manually by looking at the address table (command
`addr`, or `dump`, or use the HTTP API as explained below). You can then set
the address either with the command line option `-r` or on the CLI with the
command `router`. Endoor will not override this manual setting.

From the address table in the command line you may have learned about the IP
range of the victim's network. Let's assume all internal addresses are in the
range of 192.168.0.0/16.

So open a new shell and add a route to the tunnel device:
```shell
sudo ip route add 192.168.0.0/16 dev tun0
```

From this point you can access any address within this range from the endoor
device, e.g.:
```shell
ping 192.168.17.23
```

Endoor will send all packets coming in locally on the tunnel device to the
victim's network with a source address of the victim's node's IP an MAC
address.
Internally, endoor builds up a state table. Returning packets from the victim's
network are matched against the state table and all packets with a proper state
are then diverted back to the tunnel device. All other packets are sent back to
the node. This state-based traffic splitting allows that the endoor device and
the victim's node both can access the network although using the same MAC and
IP address.

Since the states depend on the higher layer protocols, only protocols which are
implemented within Endoor are supported (from the Endoor's point of view).
Currently this is TCP, UDP, and ICMP echo requests.

But that's more than enough for now, you can e.g. `nmap` through it ;)

# How to use Endoor as a Network Monitor

Endoor can be used as a passive network monitor and can be run on any Linux server
in your network. The difference between the infiltration mode and the monitor
mode is just that there is no inside interface defined which prevents it from
forwarding any frames.

To run it in monitoring mode start it as follows:

```shell
endoor -i null -o eth0 -a 7200 -u nobody
```

Option `-i null` disables the inside network interface within Endoor. Option `-a 7200`
lets it prune network addresses from its internal list after two hours. Option
`-u nobody` causes it to drop privileges to the unprivileged user `nobody`
after initialization. This is recommended int a safe network environment. Of
course you can add a dedicated user instead of `nobody` if you like. You could
further disable the CLI with option `-C` and start it from `systemd`.

Now you can query the observed network addresses either directly on its command
line with the command `addr` (if you didn't disable the CLI) or by using the
built-in API (see below).

# API

There is a tiny HTTP API which allows you to dump the address table as a JSON object
from within a script.
It is bound to port 8880 on localhost (`127.0.0.1`). Dump with the following command:

```shell
curl http://localhost:8880/api/v1/dump
```

If you want to expose this to the network to be able to query it from a remote server
I recommend to activate authorization. To do so put an authorization bearer (any valid
string allowed in HTTP headers) into a file and use option `-x filename` to startup
Endoor.
The HTTP client has then to send an authorization header containing this bearer.

```shell
curl -H "Authorization: Bearer my-secret-bearer" http://localhost:8880/api/v1/dump
```

It is further suggested to run it behind a reverse proxy and enable TLS on the proxy.
For the Apache web server put the following into your VHost config and enable the 
`proxy` and the `proxy_http` module (`sudo a2enmod proxy proxy_http`).

```
ProxyPass "/dump" "http://localhost:8880/api/v1/dump"
```

# Command Line

Endoor has a command line which is mainly used for debugging. It allows you to show
general interface information with `info` and dump the address table in a human readable
format with `addr`. See `help` for a list of commands.

Endoor also lets you ARP ping on the outside interface with the command `arping`.
Please be aware that an ARP
ping is pretty "loud". So use it carefully if you are conducting a pentest.

Endoor is basically absolutely passive and does not send any frames by itself (except
you force it to do an ARP ping).

# How Endoor Captures Network Addresses

Endoor reads all incoming frames, analyzes their contents and builds a hierarchical network address table. The hierarchy roughly reflects the encapsulation level where the MAC addresses are on the top level. Each address is associated with a `type` and a UNIX timestamp which is the time when this address was last seen. Each address can then have a list of sub-addresses associated with it. For example if a host has an IP and an IPv6 address then there is the MAC address on the top level and below there are two entries, one for the IP address and one for the IPv6 address.

Here is the current list of addresses and how they are found. Again, Endoor looks at incoming frames.

- MAC address. The source MAC address of all frames is registered.
- VLAN id. If frame data is encapsulated in a VLAN (`ether_type == 0x8100`), the VLAN id (1-4095) is registered as address.
- IP address. If the frame destination address is a broadcast/multicast, the source IP address is registered (except it is `0.0.0.0`).
- IPv6 address. If the frame destination address is a broadcast/multicast, the source IPv6 address is registered (except it is `::`).
- If there are UDP broadcasts for destination port 137 or 5353, the datagrams are decoded and names extracted (type `A`, `AAAA`, and `PTR`).

## Endoor Address Types and Type Numbers

Here are the address type values as they appear in Endoor's output (JSON and CLI).

| Type | Network Address |
| - | - |
| 2 | IP address |
| 10 | IPv6 address |
| 17 | MAC address |
| 47 | VLAN id |
| 137 | NetBIOS name |
| 5353 | mDNS name |

## Endoor Address Hierarchy

This is the network address hierarchy. Square brackets denote optional hierarchy levels.

```
(17) -> [ (47) ] -> (2)
                    (10) -> (137)
                            (5353)
```

# Detectability

## Physical detection

## Bridge transparency

## Self-revealed

## Timing

## State collisions

## Switch port state

## Traffic analysis

