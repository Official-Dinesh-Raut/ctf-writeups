# Host Firewall & Attack-Surface Reduction with `nftables`

**Author:** Dinesh  
**Category:** SOC / Blue Team  
**Environment:** Debian 13 VM (QEMU/libvirt), `nftables`, `nmap`, `nginx`, `redis-server`

---

## Goal

Build a default-drop host firewall using `nftables` on Debian 13, verify that only explicitly permitted services (`22/tcp` and `80/tcp`) remain reachable from the network, and prove that unauthorized services (`redis-server` on `6379/tcp`) are silently dropped at the packet filter even while actively listening on all interfaces.

## Environment

| Component | Detail |
|---|---|
| Target | Debian 13 (`linux-victim`, IP `192.168.122.44`), `openssh-server` (key-only from Lab 2), `nginx`, `redis-server`, `nftables` |
| Scanner / Host | Host machine (`192.168.122.1`), `nmap` v7.993 |
| Network | Isolated libvirt NAT network (`192.168.122.0/24`) |

## Baseline Network Exposure (Before Firewall)

Before configuring any firewall rules, I scanned `linux-victim` from the host to establish a baseline:

```bash
nmap -sV 192.168.122.44 -oN ~/lab3-before.txt
```

![Baseline Nmap scan showing port 22 open](screenshots/lab3p1-baseline-scan.png)

Only `22/tcp` (`OpenSSH`) was open, while the remaining 999 scanned TCP ports returned `closed (conn-refused)` - meaning the Linux kernel was actively responding with TCP `RST` packets on every closed port.

Next, I installed and started `nginx` inside `linux-victim` so there would be a legitimate web service to allow through the firewall, then re-scanned from the host:

```bash
nmap -sV 192.168.122.44 -oN ~/lab3-with-nginx.txt
```

![Nmap scan showing ports 22 and 80 open](screenshots/lab3p2-nginx-visible.png)

Both `22/tcp` and `80/tcp` (`nginx`) are now exposed and reachable from the network.

## Configuring Default-Drop `nftables` Rules

I installed `nftables`, enabled the service so rules persist across reboots, and wrote a stateful default-drop ruleset in `/etc/nftables.conf`:

```nft
#!/usr/sbin/nft -f

flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        iif "lo" accept
        ct state established,related accept
        ct state invalid drop

        tcp dport 22 accept
        tcp dport 80 accept

        icmp type echo-request accept

        log prefix "nft-drop: " counter drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
```

Loaded the ruleset with `sudo nft -f /etc/nftables.conf` and verified the active kernel table:

```bash
sudo nft list ruleset
```

![Loaded nftables default-drop ruleset](screenshots/lab3p3-ruleset-loaded.png)

### Post-Firewall Baseline Scan

Re-running the service scan from the host confirms that `22/tcp` and `80/tcp` still work without interruption, while the remaining 998 ports shifted from `closed (conn-refused)` to **`filtered (no-response)`**:

```bash
nmap -sV 192.168.122.44 -oN ~/lab3-after.txt
```

![Post-firewall Nmap scan showing 22 and 80 open with filtered ports](screenshots/lab3p4-after-scan.png)

## Proving Active Firewall Enforcement (`redis-server`)

Seeing ports `22` and `80` open doesn't by itself prove the firewall is blocking anything - a port with no service listening looks closed either way. To prove `nftables` is actively dropping unauthorized traffic, I installed `redis-server` on `linux-victim` and bound it to `0.0.0.0:6379` so it would listen on the external virtual NIC (`enp1s0`):

```bash
sudo ss -tlnp | grep 6379
```

![Redis actively listening on 0.0.0.0:6379](screenshots/lab3p5-redis-running-locally.png)

`redis-server` is confirmed running and listening on `0.0.0.0:6379`.

### Scanning Blocked Port `6379` from the Host

From the host, I probed port `6379` directly:

```bash
nmap -p 6379 192.168.122.44
```

![Nmap showing port 6379 filtered despite Redis running](screenshots/lab3p6-redis-blocked.png)

Nmap reports `6379/tcp filtered redis` - even though Redis is actively listening on `0.0.0.0:6379`, the `nftables` input chain silently drops the incoming `SYN` packets before they ever reach the socket.

### Full 65,535-Port Scan & Kernel Drop Logging

To verify nothing else slipped through across the full TCP port range, I ran SYN (`-sS`), no-ping (`-Pn`), and full-port (`-p-`) scans from the host:

```bash
sudo nmap -sS 192.168.122.44
nmap -Pn 192.168.122.44
nmap -p- 192.168.122.44
```

![Full 65,535-port scan showing only 22 and 80 open](screenshots/lab3p7-full-port-scan.png)

Across all 65,535 TCP ports, only `22/tcp` and `80/tcp` are reachable (`65533 filtered tcp ports`).

Finally, inspecting the kernel ring buffer via `journalctl -k` confirms `nftables` logging the exact dropped `SYN` packets from `192.168.122.1` targeting `DPT=6379`:

```bash
sudo journalctl -k | grep "nft-drop:" | tail -n 10
```

![Kernel journalctl showing nft-drop entries for port 6379](screenshots/lab3p8-drop-logging.png)

## Before vs. After Comparison

| Observation / Test | Before `nftables` | After `nftables` (`policy drop`) |
|---|---|---|
| Non-allowed ports in Nmap | `closed (conn-refused)` - kernel sends TCP `RST` | `filtered (no-response)` - packets silently dropped |
| Allowed services (`22/tcp`, `80/tcp`) | `open` | `open` (stateful `established,related` keeps sessions alive) |
| Newly started `redis-server` (`0.0.0.0:6379`) | Immediately reachable from network | `6379/tcp filtered` - blocked at kernel hook |
| Full TCP range (`nmap -p-`) | Any bound service exposed automatically | Only `22` and `80` reachable across all 65,535 ports |
| Drop visibility | None | Logged via `nft-drop:` prefix in `journalctl -k` |

## What I Learned

- **Closed vs. Filtered reveals firewall posture:** before enabling `nftables`, Nmap reported `closed (conn-refused)` because the host actively replied with TCP `RST` packets; after setting `policy drop`, those same ports reported `filtered (no-response)`.
- **Local binding matters when testing firewall rules:** Debian packages like `redis-server` default to `127.0.0.1` - verifying `0.0.0.0:6379` with `ss -tlnp` ensures a remote port test actually exercises the network interface and firewall ruleset rather than testing loopback isolation.
- **Stateful rules (`ct state established,related accept`) are essential:** placing this rule before any drop rules prevents locking yourself out of active SSH sessions when reloading a default-drop firewall.
- **Policy drops are silent unless logged:** adding an explicit `log prefix "nft-drop: " counter drop` rule at the end of the `input` chain turns silent packet drops into auditable kernel telemetry (and note that in Wazuh, custom kernel prefixes like `nft-drop:` require a local decoder/rule ≥ Level 3 before they index into the dashboard).

---

*Note: source/target IPs, MAC addresses, and hostnames in this writeup are from an isolated personal lab network and do not correspond to any production system.*

