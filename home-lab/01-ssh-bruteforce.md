# Detecting SSH Brute-Force Activity Through Log Analysis and Wazuh SIEM

**Author:** Dinesh  
**Category:** SOC / Blue Team  
**Environment:** Debian 13 VM (QEMU/libvirt), Hydra, `/var/log/auth.log`, Wazuh v4.14.7 (Docker)

---

## Goal

Simulate an SSH brute-force attack against an isolated VM and verify the activity using two layers of visibility: first by inspecting raw host logs (`/var/log/auth.log`) directly, and second by seeing how a centralized SIEM (Wazuh) detects, correlates, and maps those same events in real time.

## Environment

| Component | Detail |
|---|---|
| Target | Debian 13 (`linux-victim`, IP `192.168.122.44`), `openssh-server`, `rsyslog`, Wazuh Agent v4.14.7 (ID `003`) |
| SIEM | Single-node Wazuh v4.14.7 (Manager, Indexer, Dashboard running in Docker on the host) |
| Attacker | Host machine (`192.168.122.1`), `hydra` v9.7 |
| Network | Isolated libvirt NAT network (`192.168.122.0/24`) |
| Target account | `labtarget`, intentionally weak password (`123pass`), placed last in a 10-entry custom wordlist |

## Setup

1. Installed and enabled `rsyslog` on `linux-victim` so SSH authentication events write to `/var/log/auth.log` in a flat, greppable format.
2. Created a throwaway low-privilege account (`labtarget`) rather than targeting a real admin account, keeping the blast radius contained to the lab.
3. Built a 10-line custom wordlist with `123pass` on the final line so the exact attempt count and position were known beforehand.
4. Enrolled `linux-victim` into the Wazuh manager and confirmed it showed **Active** in the Wazuh dashboard before starting the run.

![Wazuh agent active](screenshots/lab1-agent-active.png)

## Attack

From the host:

```bash
hydra -l labtarget -P ~/wordlist.txt ssh://192.168.122.44
```

![Hydra attack output](screenshots/lab1-hydra-attack.png)

Hydra ran 10 login tries against `192.168.122.44` using 10 parallel tasks (`20:12:54` to `20:12:58`, 4 seconds total). It cracked the password (`123pass`) and reported one valid credential pair.

## Host-Level Detection and Log Analysis

Filtered `/var/log/auth.log` specifically for `sshd` entries to avoid matching my own `sudo grep` commands (since `sudo` logs every command run, naive greps will match their own command history if the search string appears in the command):

```bash
sudo grep "sshd" /var/log/auth.log | grep "Failed password"
sudo grep "sshd" /var/log/auth.log | grep "Accepted password"
```

![Failed and accepted password lines](screenshots/lab1-failed-accepted.png)

9 failed attempts and 1 accepted login, all targeting `labtarget`, all coming from `192.168.122.1` across different ephemeral source ports - matching the 10 total tries Hydra reported.

**Failed attempts by source IP and by targeted username:**

```bash
sudo grep "sshd" /var/log/auth.log | grep "Failed password" | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
sudo grep "sshd" /var/log/auth.log | grep "Failed password" | awk '{print $(NF-5)}' | sort | uniq -c
```

![Per-IP and per-username counts](screenshots/lab1-ip-username-counts.png)

All 9 failures came from one IP (`192.168.122.1`) and hit one username (`labtarget`) - a targeted brute-force against a known account rather than a wide spray across multiple users.

**First and last login-related event in the run:**

```bash
sudo grep "sshd" /var/log/auth.log | grep -E "Failed password|Accepted password" | head -1
sudo grep "sshd" /var/log/auth.log | grep -E "Failed password|Accepted password" | tail -1
```

![First and last event timestamps](screenshots/lab1-timing-order.png)

The accepted login (`09:27:55.702371-05:00`) is timestamped *before* all 9 failed attempts (`09:27:57.104967-05:00` – `09:27:58.139232-05:00`). That looks backwards if you picture a tool trying passwords strictly one after another, but it isn't a logging bug: Hydra fired 10 parallel worker tasks at once, and the thread testing `123pass` finished its SSH handshake and logged ~1.4 seconds before the other 9 failed threads finished rejecting. Seeing a valid login land chronologically ahead of a burst of failures is a clear tell of concurrent, automated attempts rather than manual typing.

*(Note on clocks: `linux-victim` runs on `UTC-05:00`, while the host and Wazuh dashboard display `UTC+05:45` - so `09:27:55-05:00` in `auth.log` equals `14:27:55 UTC` and `20:12:55` in Wazuh.)*

## Wazuh SIEM Detection

Checking the **Threat Hunting** dashboard for `linux-victim` immediately surfaced the activity without needing to touch the VM:

![Wazuh Threat Hunting dashboard](screenshots/lab1-wazuh-dashboard.png)

The dashboard flagged the burst of authentication failures alongside MITRE ATT&CK mappings under **Credential Access** (`T1110` Brute Force / Password Guessing and `T1078` Valid Accounts).

Filtering the **Events** view for authentication failures and brute-force rules (`rule.groups: (authentication_failed OR authentication_failures) OR rule.mitre.tactic: "Credential Access"`):

![Wazuh failed and brute-force events list](screenshots/lab1-wazuh-failed-list.png)

Alongside the individual failed login alerts (Rule `5760`, Level 5), Wazuh's correlation engine triggered two higher-severity detections:
- **Rule `5763` (Level 10):** `sshd: brute force trying to get access to the system, Authentication failed.`
- **Rule `40112` (Level 12):** `Multiple authentication failures followed by a success.`

Expanding Rule `5763` confirms the exact target user (`labtarget`), source IP (`192.168.122.1`), frequency (`8` grouped failures), and MITRE technique (`T1110`):

![Wazuh Rule 5763 brute-force alert detail](screenshots/lab1-wazuh-failed-detail.png)

Filtering for `rule.groups: authentication_success` and inspecting the matching `20:12:56` session event confirms the successful compromise of `labtarget` right after the failure burst:

![Wazuh successful login detail](screenshots/lab1-wazuh-success-detail.png)

### Detection Latency

Comparing the host's raw `auth.log` timestamps (converted to `UTC+05:45`) against Wazuh's alert timestamps:
- **First failed login in `auth.log`:** `20:12:57.104`
- **Last failed login in `auth.log`:** `20:12:58.139`
- **Wazuh brute-force alert (`Rule 5763`) fired:** `20:12:58.227` - **~1.12 seconds** after the first failed attempt and **~0.09 seconds** after the final failure was written to disk.

## What the Evidence Shows

- **Single source, single target:** all 9 failed attempts came from `192.168.122.1` against `labtarget` - a focused credential attack against a known account.
- **Sub-second clustering:** all 9 failures were logged within ~1.03 seconds (`09:27:57.104` to `09:27:58.139`), which rules out manual human typing.
- **Out-of-order success:** the accepted login landed ~1.4 seconds before the failed attempts due to Hydra's 10 parallel tasks completing out of order.
- **Exact volume match:** 9 failed + 1 accepted = 10 total events in `auth.log`, matching Hydra's `10 login tries` output.
- **Near real-time SIEM correlation:** Wazuh ingested the journald/syslog stream, grouped the failures into a Level 10 brute-force alert (`Rule 5763`), and flagged the subsequent login (`Rule 40112`, Level 12) in just over one second.

## Recommendations / How to Defend

- **Disable password authentication and enforce SSH keys** - removes password brute-forcing as an attack vector completely.
- **Use `fail2ban` or SSH rate-limiting** - automatically block source IPs after a small threshold of failed attempts within a tight window.
- **Alert on Level 10+ Wazuh correlation rules (`5763` and `40112`)** - `Multiple authentication failures followed by a success` (`Rule 40112`) is especially high-signal because it indicates an active brute-force attack actually succeeded and needs immediate incident response.
- **Disable root SSH login** and avoid predictable local usernames.

## What I Learned

- `sudo` command logging can pollute `auth.log` searches if your search keyword appears in a command you ran earlier - filtering by `sshd` first keeps the results clean.
- Request timing and event ordering (not just raw failure counts) are what separate automated tool behavior from human mistypes.
- Cross-checking host logs against SIEM alerts showed how Wazuh turns noisy, low-level failed login events (`Rule 5760`, Level 5) into actionable, high-severity detections (`Rule 5763` and `Rule 40112`) within seconds - and why keeping VM and SIEM timezones accounted for matters during timeline reconstruction.

---

*Note: source/target IPs and usernames in this writeup are from an isolated personal lab network and do not correspond to any production system.*

 from human mistypes.
- Cross-checking host logs against SIEM alerts showed how Wazuh turns noisy, low-level failed login events (`Rule 5760`, Level 5) into actionable, high-severity detections (`Rule 5763` and `Rule 40112`) within seconds - and why keeping VM and SIEM timezones accounted for matters during timeline reconstruction.

---

*Note: source/target IPs and usernames in this writeup are from an isolated personal lab network and do not correspond to any production system.*
