"""Read only visits and downloads from an explicitly supplied offline Chromium History snapshot."""
from contextlib import closing
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import sqlite3
import sys
from urllib.parse import urlsplit, urlunsplit


def public_url(value):
    try:
        parsed = urlsplit(value or "")
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return ""
        host = parsed.netloc.rsplit("@", 1)[-1]
        return urlunsplit((parsed.scheme, host, parsed.path, "", ""))
    except (TypeError, ValueError):
        return ""


def event_time(microseconds):
    if not isinstance(microseconds, int) or microseconds <= 0:
        return None
    try:
        return (datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=microseconds)).isoformat()
    except OverflowError:
        return None


def export(path, computer, limit):
    visits, downloads = [], []
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as database:
        database.execute("PRAGMA trusted_schema=OFF")
        database.execute("PRAGMA query_only=ON")
        database.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2_000_000)
        tables = {row[0] for row in database.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"urls", "visits"}.issubset(tables):
            raise ValueError("Select a standalone Chromium History database containing visits and urls.")
        for number, when, raw in database.execute("""
            SELECT v.id, v.visit_time, u.url FROM visits v JOIN urls u ON u.id = v.url
            ORDER BY v.visit_time DESC, v.id DESC LIMIT ?
        """, (limit,)):
            if url := public_url(raw):
                visits.append(dict(computer=computer, timestamp=event_time(when), url=url, visit_id=number))
        if "downloads" in tables:
            fields = {row[1] for row in database.execute("PRAGMA table_info(downloads)")}
            if not {"id", "start_time", "target_path"}.issubset(fields):
                raise ValueError("The downloads table requires id, start_time and target_path.")
            optional = [name for name in ("referrer", "tab_url", "hash", "state") if name in fields]
            columns = ", ".join(["id", "start_time", "target_path", *optional])
            database.row_factory = sqlite3.Row
            for row in database.execute(f"SELECT {columns} FROM downloads ORDER BY start_time DESC, id DESC LIMIT ?", (limit,)):
                item = dict(row)
                target = item.get("target_path")
                if not target:
                    continue
                record = dict(computer=computer, timestamp=event_time(item["start_time"]),
                              target_path=target, download_id=item["id"])
                # Do not create a referrer match from a URL whose query had to be removed.
                referrer = item.get("referrer") or item.get("tab_url")
                if referrer and public_url(referrer) == referrer:
                    record["referrer"] = referrer
                if "downloads_url_chains" in tables:
                    final = database.execute("""
                        SELECT url FROM downloads_url_chains WHERE id=? ORDER BY chain_index DESC LIMIT 1
                    """, (item["id"],)).fetchone()
                    if final:
                        record["url"] = public_url(final[0])
                digest = item.get("hash")
                if isinstance(digest, bytes) and len(digest) == 32:
                    record["sha256"] = digest.hex()
                if "state" in item:
                    record["state"] = str(item["state"])
                downloads.append(record)
    return {"BrowserHistory": visits, "Downloads": downloads}


if __name__ == "__main__":
    try:
        result = export(Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]))
        print(json.dumps(result, ensure_ascii=True))
    except (ValueError, sqlite3.Error, OSError) as error:
        raise SystemExit(f"Browser export failed: {error}") from None
