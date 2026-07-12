---
name: sqlmap
description: "Automated SQL injection detection, DB enumeration, dump, file I/O, and OS command execution"
requires: {}
requires_approval: true
requires_root: never
category: tools
---

Automate SQL injection discovery and database takeover with sqlmap. Supports
URL/POST/request-file/dork/multi-target inputs, full enumeration, table/column
dumps, file read/write, non-interactive OS command execution, WAF tamper, crawl,
forms, and proxy/Tor routing.

## Parameters

Target (provide at least one of: url, request_file, targets_file, log_file, dork, direct_conn):
- `url` (optional, string) — target URL with injectable parameter (e.g. "http://x/p?id=1")
- `request_file` (optional, string) — path to HTTP request file (Burp / WebScarab dump)
- `targets_file` (optional, string) — file containing multiple target URLs (one per line)
- `log_file` (optional, string) — Burp/WebScarab proxy log file to parse for targets
- `dork` (optional, string) — Google dork string to find targets
- `direct_conn` (optional, string) — direct DB connection string (e.g. "mysql://user:pass@host:3306/db")
- `data` (optional, string) — POST data string (e.g. "user=admin&pass=test")
- `param` (optional, string) — name of injectable parameter to test (-p)
- `skip_params` (optional, string) — comma-separated parameters to skip (--skip)

Detection / technique:
- `technique` (optional, string) — SQLi techniques: any of "BEUSTQ" (B=Boolean, E=Error, U=Union, S=Stacked, T=Time, Q=Inline); default "BEUST"
- `risk` (optional, integer, default: 1) — risk level 1-3
- `level` (optional, integer, default: 1) — test level 1-5
- `time_sec` (optional, integer) — seconds to wait for time-based responses (--time-sec)
- `union_cols` (optional, string) — UNION column count or range (e.g. "10-20")
- `union_char` (optional, string) — character to use for UNION brute force

Enumeration:
- `banner` (optional, boolean, default: false) — DBMS banner (--banner)
- `current_user` (optional, boolean, default: false) — --current-user
- `current_db` (optional, boolean, default: false) — --current-db
- `hostname` (optional, boolean, default: false) — --hostname
- `is_dba` (optional, boolean, default: false) — --is-dba
- `users` (optional, boolean, default: false) — list DB users
- `passwords` (optional, boolean, default: false) — dump password hashes
- `privileges` (optional, boolean, default: false) — list privileges
- `roles` (optional, boolean, default: false) — list roles
- `dbs` (optional, boolean, default: false) — list databases
- `tables` (optional, boolean, default: false) — list tables (uses `db` if set)
- `columns` (optional, boolean, default: false) — list columns
- `schema` (optional, boolean, default: false) — enumerate DBMS schema
- `count` (optional, boolean, default: false) — count entries
- `dump` (optional, boolean, default: false) — dump table entries
- `dump_all` (optional, boolean, default: false) — dump all DBs
- `db` (optional, string) — target database (-D)
- `table` (optional, string) — target table (-T)
- `columns_list` (optional, string) — comma-separated columns to dump (-C)
- `exclude` (optional, string) — DBs/tables/columns to exclude (-X)

Arbitrary execution:
- `sql_query` (optional, string) — execute custom SQL (--sql-query)
- `os_cmd` (optional, string) — non-interactive OS command via DB (--os-cmd)
- `os_shell` (optional, boolean, default: false) — interactive OS shell (rarely useful with --batch)
- `file_read` (optional, string) — read file from server filesystem (--file-read)
- `file_write` (optional, string) — local file to upload (--file-write)
- `file_dest` (optional, string) — destination path on target (--file-dest)

Auth / request:
- `cookie` (optional, string) — HTTP Cookie header
- `user_agent` (optional, string) — custom User-Agent
- `random_agent` (optional, boolean, default: false) — random User-Agent
- `referer` (optional, string) — Referer header
- `headers` (optional, string) — extra headers (newline-separated, e.g. "X-Foo: 1\\nX-Bar: 2")
- `auth_type` (optional, string) — Basic, Digest, NTLM, Bearer, PKI
- `auth_cred` (optional, string) — auth credentials (user:pass)
- `proxy` (optional, string) — proxy URL (http://host:port)
- `tor` (optional, boolean, default: false) — route via Tor
- `tor_type` (optional, string) — HTTP, SOCKS4, SOCKS5
- `delay` (optional, number) — seconds between requests
- `timeout_req` (optional, integer) — request timeout seconds (--timeout)
- `retries` (optional, integer) — retries on connection timeout
- `csrf_token` (optional, string) — CSRF token parameter name
- `csrf_url` (optional, string) — URL to fetch CSRF token from
- `safe_url` (optional, string) — periodically visit a safe URL between requests

Evasion / discovery:
- `tamper` (optional, string) — comma-separated tamper scripts (e.g. "space2comment,between,randomcase")
- `skip_urlencode` (optional, boolean, default: false) — --skip-urlencode
- `mobile` (optional, boolean, default: false) — imitate smartphone
- `crawl` (optional, integer) — crawl depth from target URL
- `forms` (optional, boolean, default: false) — parse and test forms on URL
- `hex` (optional, boolean, default: false) — use hex transfer
- `keep_alive` (optional, boolean, default: false) — persistent HTTP connections
- `null_connection` (optional, boolean, default: false) — retrieve page length only
- `predict_output` (optional, boolean, default: false) — predict common output

Session / output:
- `flush_session` (optional, boolean, default: false) — flush session for current target
- `fresh_queries` (optional, boolean, default: false) — ignore stored query results
- `dump_format` (optional, string) — CSV, HTML, or SQLITE
- `output_dir` (optional, string) — custom output directory
- `verbosity` (optional, integer) — -v level 0-6
- `threads` (optional, integer, default: 1) — concurrent threads (1-10)
- `batch` (optional, boolean, default: true) — non-interactive mode
- `extra_args` (optional, string) — raw additional sqlmap args appended as-is
- `timeout` (optional, integer, default: 600) — handler subprocess timeout in seconds

## Returns
Stdout from sqlmap (truncated at 8000 chars with marker if longer). Appends a
trailing line `[sqlmap output dir: <path>]` when the per-host output directory
can be inferred, so callers can fetch dumped CSVs.

## Notes
- Requires sqlmap installed (`apt install -y sqlmap`).
- Default handler timeout is 600s; long dumps may need a larger `timeout`.
- `risk` clamped to 1-3, `level` to 1-5, `threads` to 1-10.
- `os_shell` is interactive — prefer `os_cmd` with `batch=true`.
- Provide at least one of url/request_file/targets_file/log_file/dork/direct_conn.
- Dump files land under `~/.local/share/sqlmap/output/<host>/` unless `output_dir` set.
