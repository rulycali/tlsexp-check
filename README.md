# tlsexp-check

Reads a host list, opens a TLS connection to every endpoint, and reports how
many days remain before each certificate expires. The process exits non-zero
when any host sits below the configured threshold, which makes it usable as a
deploy gate or a cron job.

## Quick start

```sh
git clone https://github.com/rulycali/tlsexp-check
cd tlsexp-check
python -m tlsexp hosts.txt --days 21
```

`hosts.txt` accepts one entry per line; blank lines and `#` comments are skipped:

```text
# production
api.internal:443
mail.internal:465
[2001:db8::10]:443
```

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `hosts` | required | host list file |
| `--days N` | `21` | fail when fewer than N days remain |
| `--db PATH` | `tlsexp.sqlite3` | SQLite file for check history |
| `--timeout SEC` | `8` | socket timeout per host |
| `--csv PATH` | unset | also write the report as CSV |
| `--json` | off | print the report as JSON |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | all certificates above the threshold |
| `1` | at least one certificate below it or expired |
| `2` | unreadable host file, bad flag, or a failed connection |

## Sample run

```text
$ python -m tlsexp hosts.txt --days 21
host                          port   days  status
api.internal                   443     64  ok
mail.internal                  465     12  warning
```

The same rows land in the SQLite store, so `checks` keeps a per-host history
keyed by `(host, port, checked_at)`. Every run inserts a new row instead of
overwriting the previous one.

## Tests

```sh
python -m unittest discover -s tests -v
```

Tests cover host parsing (comments, ports, bracketed IPv6), the SQLite round
trip, threshold boundaries, and CSV output. No network access is required: the
fetch step is replaced by a stub in the exit-code test.
