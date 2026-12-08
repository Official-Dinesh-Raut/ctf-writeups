# SSH Hardening: Eliminating Password Brute-Force Attack Surface

**Author:** Dinesh  
**Category:** SOC / Blue Team  
**Environment:** Debian 13 VM (QEMU/libvirt), OpenSSH, Hydra, `/var/log/auth.log`, Wazuh v4.14.7 (Docker)

---

## Goal

Take the vulnerable SSH configuration exploited in Lab 1, migrate authentication to Ed25519 SSH keys, disable password and root logins in `sshd_config`, and prove through both direct login tests and a repeat Hydra brute-force run that the password-guessing attack surface is completely gone.

## Environment

| Component | Detail |
|---|---|
| Target | Debian 13 (`linux-victim`, IP `192.168.122.44`), `openssh-server`, `rsyslog`, Wazuh Agent v4.14.7 (ID `003`) |
| SIEM | Single-node Wazuh v4.14.7 (Manager, Indexer, Dashboard running in Docker on the host) |
| Attacker / Admin | Host machine (`192.168.122.1`), `ssh-keygen`, `hydra` v9.7 |
| Network | Isolated libvirt NAT network (`192.168.122.0/24`) |

## Baseline Verification (Before Hardening)

Before changing any configuration, I checked the running `sshd` parameters on `linux-victim` using `sshd -T` (which dumps the actual effective configuration rather than just raw text in `sshd_config`):

```bash
sudo sshd -T | grep -Ei "passwordauthentication|permitrootlogin|pubkeyauthentication"
```

![Baseline sshd configuration](screenshots/lab2p1-baseline-config.png)

`passwordauthentication yes` was active by default, confirming the password attack surface seen in Lab 1 was still open.

To confirm the baseline behavior from the host, I forced password-only authentication (`PubkeyAuthentication=no`):

```bash
ssh -o PubkeyAuthentication=no analyst@192.168.122.44
```

![Baseline password login succeeding](screenshots/lab2p2-baseline-password-login.png)

The server prompted for a password and granted shell access.

## Key-Based Authentication Setup

Before turning off password authentication, I generated a dedicated Ed25519 key pair on the host and installed the public key into `analyst`'s `authorized_keys` on `linux-victim`:

```bash
ssh-keygen -t ed25519 -C "lab-key" -f ~/.ssh/lab_vm_key
ssh-copy-id -i ~/.ssh/lab_vm_key.pub analyst@192.168.122.44
```

Then verified passwordless login worked end-to-end:

```bash
ssh -i ~/.ssh/lab_vm_key analyst@192.168.122.44
```

![Key-based login working without password](screenshots/lab2p3-key-login-works.png)

Logged straight in with zero password prompt. *(Note: key-based auth was configured on `analyst` so administrative access stayed intact, while `labtarget` was left with its weak password to serve as the target for the Hydra re-test—since `PasswordAuthentication no` applies globally across all accounts.)*

## Hardening `sshd_config`

1. Checked `/etc/ssh/sshd_config.d/` first to make sure no drop-in override files were silently re-enabling password auth (`ls /etc/ssh/sshd_config.d/` returned empty).
2. Updated `/etc/ssh/sshd_config` with:
   ```text
   PasswordAuthentication no
   PermitRootLogin no
   PubkeyAuthentication yes
   ```
3. Validated the configuration syntax with `sudo sshd -t` (no output = valid) while keeping a second SSH session open as a safety net, then restarted the service (`sudo systemctl restart ssh`).
4. Re-checked the effective runtime configuration:

```bash
sudo sshd -T | grep -Ei "passwordauthentication|permitrootlogin|pubkeyauthentication"
```

![Hardened sshd configuration](screenshots/lab2p4-hardened-config.png)

Both `passwordauthentication no` and `permitrootlogin no` are now enforced, with `pubkeyauthentication yes` active.

## Post-Hardening Verification

### 1. Password Login Blocked

Re-ran the exact baseline test from the host with public-key auth disabled:

```bash
ssh -o PubkeyAuthentication=no analyst@192.168.122.44
```

![Password login blocked](screenshots/lab2p5-password-login-blocked.png)

Rejected immediately with `Permission denied (publickey)` - `sshd` no longer offers password authentication as an allowed method.

### 2. Root Login Blocked

Tested direct SSH access as `root`:

```bash
ssh root@192.168.122.44
```

![Root login blocked](screenshots/lab2p6-root-login-blocked.png)

Blocked outright (`Permission denied (publickey)`), while `ssh -i ~/.ssh/lab_vm_key analyst@192.168.122.44` continued to connect normally.

### 3. Re-Running the Lab 1 Hydra Attack

Truncated `/var/log/auth.log` on `linux-victim` for a clean run, then fired the exact same Hydra brute-force command against `labtarget` (whose password was still `123pass` on the final line of `wordlist.txt`):

```bash
hydra -l labtarget -P ~/wordlist.txt ssh://192.168.122.44
```

![Hydra failing against hardened SSH](screenshots/lab2p7-hydra-fails-after-hardening.png)

Unlike Lab 1 (where Hydra cracked `123pass` in 4 seconds), Hydra failed immediately because the SSH server does not advertise `password` authentication during protocol negotiation.

### 4. Wazuh SIEM Telemetry After Hardening

Checking Wazuh's **Threat Hunting -> Events** view for `agent.name: linux-victim` with `rule.groups: (authentication_failed OR authentication_failures)` after the Hydra run:

![Wazuh dashboard showing zero authentication failures](screenshots/lab2p8-wazuh-hardened-attempt.png)

**0 hits.** Because `PasswordAuthentication no` rejects password attempts at the SSH pre-authentication layer (`[preauth]`) before PAM is ever invoked, no `Failed password` events (`Rule 5760`) or brute-force correlation alerts (`Rule 5763` / `Rule 40112`) are generated.

## Before vs. After Comparison

| Metric / Test | Lab 1 (Default Config) | Lab 2 (Hardened Config) |
|---|---|---|
| `PasswordAuthentication` | `yes` | `no` |
| `PermitRootLogin` | `prohibit-password` / default | `no` |
| `ssh -o PubkeyAuthentication=no` | Prompts for password & succeeds | `Permission denied (publickey)` immediately |
| `hydra -l labtarget -P wordlist.txt` | Cracked `123pass` in 4s (`10` tries) | Aborted immediately (`0` valid passwords) |
| Wazuh Alerts Generated | 9x Rule `5760`, Rule `5763` (Lvl 10), Rule `40112` (Lvl 12) | `0` authentication failure alerts |

## What I Learned

- **Always verify effective config with `sshd -T`:** editing `/etc/ssh/sshd_config` isn't enough if a file in `/etc/ssh/sshd_config.d/` overrides it later-`sshd -T` shows what the daemon is actually running.
- **Test key login and keep a backup session open before restarting `ssh`:** validating syntax (`sshd -t`) and keeping an active session alive prevents locking yourself out of a remote box.
- **Hardening changes what reaches your SIEM:** disabling password auth doesn't just stop brute-force attacks-it cuts off authentication-layer noise completely because attackers are dropped at `[preauth]` before PAM ever processes a password guess.

---

*Note: source/target IPs, keys, and usernames in this writeup are from an isolated personal lab network and do not correspond to any production system.*

