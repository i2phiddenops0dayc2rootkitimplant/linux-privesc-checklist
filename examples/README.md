# Sample collector output

The files in `sample_collect/` are sanitized examples. They contain reserved
hostnames and paths for demonstration only. No private key content or
credential value is present.

```
python3 scripts/parse.py --input examples/sample_collect
```

The parser ranks passwordless sudo and writable scheduled-job locations as
high priority. SUID candidates, capabilities, writable paths, and PATH entries
are medium priority. Loopback listeners and credential-path metadata are low
priority.
