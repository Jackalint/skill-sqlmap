import os
import shutil
import subprocess
from urllib.parse import urlparse

from modules.log_bridge import log_error, log_info, log_warn


# Local output cap for the returned stdout preview, matching sibling skills
# (web-search/deobfuscate-javascript default max_output_chars=8000) and kept
# as one named constant instead of a repeated literal.
_MAX_OUTPUT_CHARS = 8000


def _clamp(val, lo, hi, default):
    try:
        v = int(val)
    except (TypeError, ValueError):
        return default
    if v < lo:
        return lo
    if v > hi:
        return hi
    return v


def _add_flag(cmd, args, key, flag):
    if args.get(key):
        cmd.append(flag)


def _add_opt(cmd, args, key, flag, cast=str):
    val = args.get(key)
    if val is None or val == "" or val is False:
        return
    cmd.extend([flag, cast(val)])


def _infer_output_dir(args, url):
    custom = args.get("output_dir")
    if custom:
        return str(custom)
    host = None
    if url:
        try:
            host = urlparse(url).hostname
        except Exception:
            host = None
    if not host:
        return None
    home = os.path.expanduser("~")
    return os.path.join(home, ".local", "share", "sqlmap", "output", host)


def handle_sqlmap(args):
    # Target sources
    url = args.get("url", "") or ""
    request_file = args.get("request_file", "")
    targets_file = args.get("targets_file", "")
    log_file = args.get("log_file", "")
    dork = args.get("dork", "")
    direct_conn = args.get("direct_conn", "")

    target_sources = [url, request_file, targets_file, log_file, dork, direct_conn]
    if not any(target_sources):
        return ("Error: must provide one of url, request_file, targets_file, "
                "log_file, dork, or direct_conn")

    if shutil.which("sqlmap") is None:
        return "Error: sqlmap not found. Install with: sudo apt install -y sqlmap"

    # Validate technique
    technique = (args.get("technique", "BEUST") or "BEUST").upper()
    if any(ch not in "BEUSTQ" for ch in technique) or not technique:
        return f"Error: invalid technique '{technique}'. Allowed letters: B, E, U, S, T, Q"

    risk = _clamp(args.get("risk", 1), 1, 3, 1)
    level = _clamp(args.get("level", 1), 1, 5, 1)
    threads = _clamp(args.get("threads", 1), 1, 10, 1)

    batch = args.get("batch", True)
    timeout = _clamp(args.get("timeout", 600), 10, 86400, 600)

    cmd = ["sqlmap"]

    # Target
    if url:
        cmd.extend(["-u", url])
    if request_file:
        cmd.extend(["-r", request_file])
    if targets_file:
        cmd.extend(["-m", targets_file])
    if log_file:
        cmd.extend(["-l", log_file])
    if dork:
        cmd.extend(["-g", dork])
    if direct_conn:
        cmd.extend(["-d", direct_conn])

    if batch:
        cmd.append("--batch")

    cmd.extend([
        "--technique", technique,
        "--risk", str(risk),
        "--level", str(level),
        "--threads", str(threads),
    ])

    # Request body / params
    _add_opt(cmd, args, "data", "--data")
    _add_opt(cmd, args, "param", "-p")
    _add_opt(cmd, args, "skip_params", "--skip")
    _add_opt(cmd, args, "cookie", "--cookie")
    _add_opt(cmd, args, "user_agent", "--user-agent")
    _add_flag(cmd, args, "random_agent", "--random-agent")
    _add_opt(cmd, args, "referer", "--referer")
    _add_opt(cmd, args, "headers", "--headers")
    _add_opt(cmd, args, "auth_type", "--auth-type")
    _add_opt(cmd, args, "auth_cred", "--auth-cred")
    _add_opt(cmd, args, "proxy", "--proxy")
    _add_flag(cmd, args, "tor", "--tor")
    _add_opt(cmd, args, "tor_type", "--tor-type")
    _add_opt(cmd, args, "delay", "--delay")
    _add_opt(cmd, args, "timeout_req", "--timeout")
    _add_opt(cmd, args, "retries", "--retries")
    _add_opt(cmd, args, "csrf_token", "--csrf-token")
    _add_opt(cmd, args, "csrf_url", "--csrf-url")
    _add_opt(cmd, args, "safe_url", "--safe-url")

    # Detection tuning
    _add_opt(cmd, args, "time_sec", "--time-sec")
    _add_opt(cmd, args, "union_cols", "--union-cols")
    _add_opt(cmd, args, "union_char", "--union-char")

    # Enumeration toggles
    _add_flag(cmd, args, "banner", "--banner")
    _add_flag(cmd, args, "current_user", "--current-user")
    _add_flag(cmd, args, "current_db", "--current-db")
    _add_flag(cmd, args, "hostname", "--hostname")
    _add_flag(cmd, args, "is_dba", "--is-dba")
    _add_flag(cmd, args, "users", "--users")
    _add_flag(cmd, args, "passwords", "--passwords")
    _add_flag(cmd, args, "privileges", "--privileges")
    _add_flag(cmd, args, "roles", "--roles")
    _add_flag(cmd, args, "dbs", "--dbs")
    _add_flag(cmd, args, "tables", "--tables")
    _add_flag(cmd, args, "columns", "--columns")
    _add_flag(cmd, args, "schema", "--schema")
    _add_flag(cmd, args, "count", "--count")
    _add_flag(cmd, args, "dump", "--dump")
    _add_flag(cmd, args, "dump_all", "--dump-all")

    # Target refinement
    _add_opt(cmd, args, "db", "-D")
    _add_opt(cmd, args, "table", "-T")
    _add_opt(cmd, args, "columns_list", "-C")
    _add_opt(cmd, args, "exclude", "-X")

    # Execution
    _add_opt(cmd, args, "sql_query", "--sql-query")
    _add_opt(cmd, args, "os_cmd", "--os-cmd")
    _add_flag(cmd, args, "os_shell", "--os-shell")
    _add_opt(cmd, args, "file_read", "--file-read")
    _add_opt(cmd, args, "file_write", "--file-write")
    _add_opt(cmd, args, "file_dest", "--file-dest")

    # Evasion / discovery
    _add_opt(cmd, args, "tamper", "--tamper")
    _add_flag(cmd, args, "skip_urlencode", "--skip-urlencode")
    _add_flag(cmd, args, "mobile", "--mobile")
    _add_opt(cmd, args, "crawl", "--crawl")
    _add_flag(cmd, args, "forms", "--forms")
    _add_flag(cmd, args, "hex", "--hex")
    _add_flag(cmd, args, "keep_alive", "--keep-alive")
    _add_flag(cmd, args, "null_connection", "--null-connection")
    _add_flag(cmd, args, "predict_output", "--predict-output")

    # Session / output
    _add_flag(cmd, args, "flush_session", "--flush-session")
    _add_flag(cmd, args, "fresh_queries", "--fresh-queries")
    _add_opt(cmd, args, "dump_format", "--dump-format")
    _add_opt(cmd, args, "output_dir", "--output-dir")

    verbosity = args.get("verbosity")
    if verbosity is not None and verbosity != "":
        v = _clamp(verbosity, 0, 6, 1)
        cmd.append(f"-v{v}")

    extra = args.get("extra_args")
    if extra:
        try:
            import shlex
            cmd.extend(shlex.split(str(extra)))
        except Exception as e:
            log_warn("sqlmap extra_args parse failed", extra={"error": str(e)})

    try:
        log_info("sqlmap starting", extra={"target": url or request_file or targets_file or dork or direct_conn})
        result = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = (result.stdout or "").strip()
        stderr = (result.stderr or "").strip()

        if not output and stderr:
            return f"Error: {stderr[:4000]}"
        if not output:
            return f"No output from sqlmap (exit {result.returncode})."

        out_dir = _infer_output_dir(args, url)
        suffix = ""
        if out_dir:
            suffix = f"\n[sqlmap output dir: {out_dir}]"

        if len(output) > _MAX_OUTPUT_CHARS:
            remaining = len(output) - _MAX_OUTPUT_CHARS
            return output[:_MAX_OUTPUT_CHARS] + f"\n... [truncated, {remaining} more chars]" + suffix
        return output + suffix

    except subprocess.TimeoutExpired:
        return f"Error: sqlmap timed out after {timeout} seconds."
    except FileNotFoundError:
        return "Error: sqlmap not found. Install with: sudo apt install -y sqlmap"
    except Exception as e:
        log_error("sqlmap handler failed", exception=e, extra={"target": url})
        return f"Error running sqlmap: {e}"
