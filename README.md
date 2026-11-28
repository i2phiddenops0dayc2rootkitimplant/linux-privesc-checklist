# linux-privesc-checklist

A structured offline checklist for reviewing privilege-escalation paths on a
Linux system, with a read-only collector and a parser that ranks the results.

## Contents

- `checklist.md`: prioritized checks, commands, and what each result means
- `scripts/collect.sh`: read-only collector that writes sanitized files to a
  directory you choose
- `scripts/parse.py`: turns collector output into a ranked report
- `examples/sample_collect/`: sanitized sample output for offline testing

## Usage

```
sh scripts/collect.sh --help
sh scripts/collect.sh /root/.temp/kali-community/privesc-run
python3 scripts/parse.py --input /root/.temp/kali-community/privesc-run --output report.md
python3 scripts/parse.py --input examples/sample_collect
```

The collector creates the output directory and writes only fixed file names
inside it. It uses no network, installs nothing, changes no services, and never
reads private keys or credential file contents. Sensitive paths are recorded by
path, owner, and mode only.

## What the parser ranks

High: passwordless sudo, uid 0, writable scheduled-job locations.
Medium: unexpected SUID/SGID paths, capabilities, world-writable files, unsafe
PATH entries. Low: loopback listeners and sensitive-path metadata.

Each finding cites the collector file it came from. A finding is a review lead,
not proof of escalatable access.

## Exit codes

0 success, 1 write failure, 2 usage or input error.

## License

MIT. See `LICENSE`.
