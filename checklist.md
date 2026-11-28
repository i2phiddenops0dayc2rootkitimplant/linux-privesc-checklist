# Linux privilege-escalation checklist

A systematic, read-only workflow for reviewing a Linux system you are
authorized to assess. Start with identity and obvious configuration mistakes,
then move to services, scheduled tasks, credentials exposure, and kernel
version. Every step records a command and explains what the result means.

## Order of work

1. Record identity, hostname, kernel, and distribution.
2. Check current privileges and group membership.
3. Look for sudo rules, SUID/SGID binaries, and capabilities.
4. Review running processes and service definitions.
5. Review scheduled jobs and writable paths.
6. Inspect environment, shell history, and configuration files by path only.
7. Check network exposure and local sockets from the host itself.
8. Compare kernel and package versions with known issues from external sources.

## 1. Identity and baseline

```
id; whoami; hostname; uname -a
cat /etc/os-release
```

`uid=0` means the session is already root. Group names such as `sudo`, `wheel`,
or `docker` can be meaningful even for a non-root user. Kernel and distro
strings guide later version research.

## 2. Current privileges

```
sudo -n -l
```

A list without a password prompt means sudo is available for this session.
`NOPASSWD` entries are higher priority than entries that require a password.
A permission error means continue with unprivileged checks.

## 3. SUID, SGID, and capabilities

```
find / -xdev -perm -4000 -type f 2>/dev/null
find / -xdev -perm -2000 -type f 2>/dev/null
getcap -r / 2>/dev/null
```

Known administrative binaries are normal. Unexpected custom binaries, old
versions of helpers, or capabilities on interpreters deserve review. A result
only indicates a candidate; impact depends on the binary's behavior and local
policy.

## 4. Processes and services

```
ps auxww
systemctl list-units --type=service --state=running
```

Look for processes running as root with arguments that reference writable
paths, configuration files in user-controlled directories, or credentials in
command lines. Do not restart or modify services during this review.

## 5. Scheduled work

```
crontab -l
ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null
systemctl list-timers --all
```

Writable cron directories or scripts are common findings. A timer unit is as
important as a crontab entry. Record the owner and permissions for each file.

## 6. Paths and environment

```
echo "$PATH"
env | sort
ls -la /home
find /home /tmp -xdev -type f -perm -0002 2>/dev/null
```

A writable directory early in `PATH` may affect scripts that call commands
without absolute paths. Environment values can reveal configuration locations.
Do not print private key contents or credential files.

## 7. Local network exposure

```
ss -lntp
```

Loopback-only listeners are often internal services. A listener running as
root with a weak local application can matter even when it is not reachable
from another host.

## 8. Version comparison

Record the exact kernel and package versions, then compare them with current
advisories from a trusted source. Do not run an exploit as part of a checklist
review. A version match is a hypothesis that needs validation.

## Reporting

Rank findings by the access already available and the change in privilege they
would provide. Keep evidence: command, output, file path, owner, and mode.
Separate confirmed issues from candidates that need more testing.

## License

MIT. See `LICENSE`.
