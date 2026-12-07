# Detecting SSH Brute-Force Activity Through Log Analysis

**Author:** Dinesh
**Category:** SOC / Blue Team
**Environment:** Debian 13 VM (QEMU/libvirt), Hydra, `/var/log/auth.log`

---

## Goal

Simulate an SSH brute-force attack against an isolated VM and determine, purely from log evidence, whether an attack occurred, who it targeted, how it behaved, and whether it succeeded - without being told any of that in advance.

## Environment

| Component | Detail |
|---|---|
| Target | Debian 13, `openssh-server`, `rsyslog` for flat-file logging |
| Attacker | Host machine, `hydra` |
| Network | Isolated libvirt NAT network (`192.168.122.0/24`) |
| Target account | `labtarget`, intentionally weak password, placed last in a small custom wordlist |

## Setup

1. Installed and enabled `rsyslog` on the target so SSH auth events write to `/var/log/auth.log` in a flat, greppable format.
2. Created a throwaway low-privilege account (`labtarget`) rather than attacking a real admin account, to keep the blast radius contained to the lab.
3. Built a small custom wordlist (not downloaded) so the "correct" password's position in the list is known and controllable.

## Attack

From the host:

    hydra -l labtarget -P ~/wordlist.txt ssh://192.168.122.44

![hydra attack output](screenshots/hydrapart.png)

Hydra ran 7 login attempts against the target, using 7 parallel tasks by default. It found the correct password (`123pass`) and reported one valid credential pair.

## Detection and Analysis

Filtered the auth log specifically for `sshd` entries to avoid matching the analysis commands themselves (a `sudo grep ...` command is logged by `sudo`, and if that command's text contains the search string, naive greps match their own history):

    sudo grep "sshd" /var/log/auth.log | grep "Failed password"
    sudo grep "sshd" /var/log/auth.log | grep "Accepted password"

![failed and accepted password lines](screenshots/logspart.png)

6 failed attempts and 1 accepted login, all for the account `labtarget`, all from the same source IP, all within about 0.3 seconds of each other — matching the 7 login tries Hydra reported.

**Failed attempts by source IP and by targeted username:**

    sudo grep "sshd" /var/log/auth.log | grep "Failed password" | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
    sudo grep "sshd" /var/log/auth.log | grep "Failed password" | awk '{print $(NF-5)}' | sort | uniq -c

![per-IP and per-username counts](screenshots/logspart2.png)

All 6 failures: one source IP (`192.168.122.1`), one targeted username (`labtarget`) — a focused credential attack against a single known account, not a broad spray across multiple usernames.

**First and last login-related event in the run:**

    sudo grep "sshd" /var/log/auth.log | grep -E "Failed password|Accepted password" | head -1
    sudo grep "sshd" /var/log/auth.log | grep -E "Failed password|Accepted password" | tail -1

![first and last event, accepted login logged before the failures](screenshots/logspart3.png)

The accepted login (`05:05:28.374`) is timestamped *before* several of the failed attempts (`05:05:30.3xx` - `05:05:30.6xx`). This looks backwards if you assume a wordlist is tried strictly one password at a time, but it isn't a logging error: Hydra's warning banner in the attack output states it was running with up to 7 parallel tasks. Several login attempts were fired at effectively the same moment, and the connection testing the correct password simply completed and logged slightly earlier than some of the wrong-password attempts, purely due to processing/network timing. A successful login appearing chronologically ahead of some failures is itself a signal of concurrent, tool-driven attempts rather than someone trying passwords one at a time by hand.

## What the Evidence Shows

- **Single source, single target:** every failed attempt came from one IP and targeted one username - consistent with a focused credential attack against a known account, not a broad username enumeration spray.
- **Sub-second request timing:** 6 failed attempts logged within roughly 0.3 seconds is the clearest indicator this was automated rather than a person mistyping a password - no human can submit six distinct SSH authentication attempts in under a second.
- **Out-of-order success:** the one accepted login was logged before some of the failed attempts, which matches Hydra's parallel-task behavior rather than a strictly sequential wordlist walk.
- **Attack volume matches tool output:** 6 failed + 1 accepted = 7 total attempts, exactly matching Hydra's own reported "7 login tries."

## Recommendations / How to Defend

- **Disable password authentication entirely, enforce key-only SSH** - eliminates this attack class outright rather than just detecting it.
- **fail2ban or equivalent rate-limiting** - ban a source IP after N failed attempts within a short window; this dataset suggests a threshold well under one second between attempts as a strong automated-attack signal.
- **Centralized log forwarding and alerting** (e.g. Wazuh) so this kind of pattern is surfaced automatically instead of requiring manual `grep` after the fact.
- **Disable root login** and enforce non-default, non-guessable usernames for any account reachable over SSH.

## What I Learned

- `sudo`'s own command logging can contaminate `auth.log` searches if your search string happens to appear in a command you already ran - filtering by log source (`sshd`) before filtering by keyword avoids this.
- Timing analysis (not just counting) is what actually separates "someone mistyped a password twice" from "this is a scripted attack" - the count alone isn't the signal, the sub-second clustering is.
- My first pass at analysis was wrong. My initial grep returned noisy, misleading counts before I realized the problem. I caught and fixed it. I assumed a single grep command would give me clean data immediately - it didn't, and figuring out why taught me more about how logging actually works than if it had worked the first time.
- Re-running the same attack twice produced different attempt counts (8 vs 6), both times matching Hydra's own reported number of login tries for that run - a reminder to always cross-check log-derived numbers against the tool's own summary output rather than assuming a fixed expected count.

---

*Note: source/target IPs and usernames in this writeup are from an isolated personal lab network and do not correspond to any production system.*
