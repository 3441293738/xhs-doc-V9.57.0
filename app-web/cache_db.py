#!/usr/bin/env python3
"""SQLite persistence layer for XHS 9.57.0 Pure-Protocol Web Console.

Caches successful read/content API responses (homefeed, search, note detail,
comments, sub-comments, user profiles, generic content endpoints) in a local
WAL-mode SQLite database (`dynamic/console_cache.db` by default) so repeated
drilling into note details / comments / user profiles returns instantaneously
without burning rate limits, while always supporting explicit live refresh.

Privacy & Safety:
  * Auth/login/activate/token routes are NEVER cached.
  * Sensitive auth headers (cookie, authorization, sid, xy-tt, x-mini-*, shield)
    are stripped before persistence.
  * Only successful HTTP 200, non-decoy-406, business-OK (code == 0 / success == True)
    JSON responses are stored.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

if os.environ.get("XHS_DATA_DIR"):
    DEFAULT_DB_PATH = Path(os.environ["XHS_DATA_DIR"]).resolve() / "console_cache.db"
elif getattr(sys, "frozen", False):
    DEFAULT_DB_PATH = Path(sys.executable).resolve().parent / "dynamic" / "console_cache.db"
else:
    DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "dynamic" / "console_cache.db"

_NEVER_CACHE_PATH_SUBSTRS = (
    "/user/login",
    "/user/activate",
    "/user/refresh_session",
    "/api/sc/tt",
    "/register/android",
    "/profile/android",
    "/interaction/",
    "/comment/post",
    "/follow",
    "/like",
    "/collect",
)

_SENSITIVE_HEADER_KEYS = frozenset({
    "cookie",
    "set-cookie",
    "authorization",
    "shield",
    "xy-tt",
    "x-mini-gid",
    "x-mini-mua",
    "x-mini-s1",
    "x-mini-s2",
    "x-mini-sig",
    "xy-common-params",
    "xy-ter-str",
})

_EPHEMERAL_QUERY_KEYS = frozenset({
    "search_id",
    "xsec_token",
    "xsec_source",
    "launchtimes",
    "trace_id",
    "request_id",
    "t",
    "_t",
    "timestamp",
})


def is_cacheable_endpoint(method: str, url: str) -> bool:
    """Return True if this endpoint is safe and useful to persist in SQLite."""
    m = (method or "GET").upper()
    if m not in ("GET", "POST"):
        return False
    parts = urllib.parse.urlsplit(url or "")
    path = (parts.path or "").lower()
    if not path or path == "/":
        return False
    if any(bad in path for bad in _NEVER_CACHE_PATH_SUBSTRS):
        return False
    return True


def is_cacheable_response(res: dict[str, Any]) -> bool:
    """Only cache genuine HTTP 200 non-decoy JSON responses with business success."""
    if not isinstance(res, dict) or not res.get("ok"):
        return False
    if res.get("dry_run") or res.get("decoy_406"):
        return False
    if int(res.get("status") or 0) != 200:
        return False
    j = res.get("json")
    if not isinstance(j, dict):
        return False
    if j.get("success") is False:
        return False
    code = j.get("code")
    if code is not None and code != 0:
        return False
    return True


def sanitize_headers_for_cache(headers: dict[str, Any] | None) -> dict[str, str]:
    """Strip credentials / auth tokens before writing header metadata to SQLite."""
    if not isinstance(headers, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        ks = str(k)
        if ks.lower() in _SENSITIVE_HEADER_KEYS:
            continue
        out[ks] = str(v)[:300]
    return out


def build_canonical_key(
    method: str,
    url: str,
    body: str = "",
    cluster: str = "cn",
) -> tuple[str, str, str]:
    """Derive a stable `(cache_key, entity_type, entity_id)` for an XHS API request.

    Normalizes volatile query params (`xsec_token`, `search_id`, etc.) and host
    cluster variants (`xiaohongshu.com` vs `rnote.com`) so navigating to the same
    note detail, comment thread, or user profile hits the persisted record.
    """
    m = (method or "GET").upper()
    parts = urllib.parse.urlsplit(url or "")
    path = "/" + (parts.path or "").lstrip("/")
    qs = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    qget = lambda k: (qs.get(k) or [""])[0].strip()

    # 1. Note Detail (imagefeed / note/feed / detailfeed)
    if (
        "/note/imagefeed" in path
        or "/note/feed" in path
        or "/note/detailfeed" in path
    ):
        nid = qget("note_id")
        if nid:
            return f"note_detail:{nid}", "note_detail", nid

    # 2. Sub-comments
    if "/note/comment/sub_comments" in path:
        nid = qget("note_id")
        cid = qget("comment_id")
        start = qget("start") or qget("cursor")
        if nid and cid:
            return f"sub_comments:{nid}:{cid}:start={start}", "sub_comments", f"{nid}:{cid}"

    # 3. Comment List
    if "/note/comment/list" in path:
        nid = qget("note_id")
        start = qget("start") or qget("cursor")
        if nid:
            return f"comment_list:{nid}:start={start}", "comment_list", nid

    # 4. User Profile (user/info)
    if "/user/info" in path:
        uid = qget("user_id") or qget("target_user_id")
        if uid:
            return f"user_info:{uid}", "user_info", uid

    # 5. Current User (user/me)
    if "/user/me" in path:
        return f"user_me:{cluster or 'cn'}", "user_profile", "me"

    # 6. Search Notes (ignore random search_id!)
    if "/search/notes" in path:
        kw = qget("keyword")
        page = qget("page") or "1"
        sort = qget("sort")
        filters = qget("filters")
        fhash = hashlib.sha256(filters.encode("utf-8")).hexdigest()[:10] if filters else ""
        return (
            f"search_notes:kw={kw}:p={page}:sort={sort}:f={fhash}",
            "note_feed",
            kw or f"page:{page}",
        )

    # 7. Search Users
    if "/search/user" in path:
        kw = qget("keyword")
        page = qget("page") or "1"
        return f"search_user:kw={kw}:p={page}", "user_list", kw or f"page:{page}"

    # 8. Homefeed
    if "/homefeed" in path:
        oid = qget("oid") or "homefeed_recommend"
        start = qget("start") or "0"
        return f"homefeed:{oid}:start={start}", "note_feed", f"{oid}:{start}"

    # 9. Generic canonical fallback
    stable_pairs: list[tuple[str, str]] = []
    for k in sorted(qs.keys()):
        if k.lower() in _EPHEMERAL_QUERY_KEYS:
            continue
        for v in qs[k]:
            stable_pairs.append((k, v))
    q_norm = urllib.parse.urlencode(stable_pairs)
    b_hash = hashlib.sha256((body or "").encode("utf-8")).hexdigest()[:12] if body else ""
    raw_sig = f"{m}:{path}?{q_norm}#{b_hash}"
    digest = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()[:20]
    return f"generic:{path}:{digest}", "generic", path


def _pick_first_img_url(obj: Any) -> str:
    if not isinstance(obj, dict):
        return ""
    for k in ("url", "url_size_large", "image", "images", "imageb", "avatar", "thumbnail", "first_frame"):
        v = obj.get(k)
        if isinstance(v, str) and v.startswith(("http://", "https://")):
            return v
    ml = obj.get("url_multi_level")
    if isinstance(ml, dict):
        for k in ("medium", "low", "high"):
            v = ml.get(k)
            if isinstance(v, str) and v.startswith(("http://", "https://")):
                return v
    return ""


def extract_display_metadata(
    entity_type: str,
    entity_id: str,
    url: str,
    resp_json: dict[str, Any] | None,
) -> tuple[str, str, str, int]:
    """Extract `(title, cover_url, author_name, item_count)` from response JSON for UI display."""
    title = ""
    cover = ""
    author = ""
    count = 0
    data = resp_json.get("data") if isinstance(resp_json, dict) else None

    if entity_type == "note_detail":
        note = None
        if isinstance(data, list) and data:
            grp = data[0] if isinstance(data[0], dict) else {}
            nl = grp.get("note_list") if isinstance(grp, dict) else None
            if isinstance(nl, list) and nl:
                note = nl[0]
                count = sum(len(g.get("note_list") or []) for g in data if isinstance(g, dict))
                if isinstance(grp.get("user"), dict):
                    author = str(grp["user"].get("nickname") or grp["user"].get("name") or "")
        elif isinstance(data, dict):
            note = data
            count = 1
        if isinstance(note, dict):
            title = str(note.get("title") or note.get("display_title") or note.get("desc") or "").strip()[:80]
            u = note.get("user") if isinstance(note.get("user"), dict) else {}
            author = author or str(u.get("nickname") or u.get("name") or "")
            imgs = note.get("images_list") or note.get("image_list") or []
            if isinstance(imgs, list) and imgs:
                cover = _pick_first_img_url(imgs[0])
                count = len(imgs)
            elif isinstance(note.get("video_info_v2"), dict):
                cover = _pick_first_img_url((note["video_info_v2"] or {}).get("image"))

    elif entity_type == "note_feed":
        notes: list[dict[str, Any]] = []
        if isinstance(data, list):
            notes = [x for x in data if isinstance(x, dict)]
        elif isinstance(data, dict):
            raw_items = data.get("items") or data.get("notes") or []
            if isinstance(raw_items, list):
                for it in raw_items:
                    if not isinstance(it, dict):
                        continue
                    if isinstance(it.get("note"), dict):
                        notes.append(it["note"])
                    elif it.get("images_list") or it.get("display_title") or it.get("title"):
                        notes.append(it)
        count = len(notes)
        if notes:
            first = notes[0]
            imgs = first.get("images_list") or []
            if isinstance(imgs, list) and imgs:
                cover = _pick_first_img_url(imgs[0])
            u = first.get("user") if isinstance(first.get("user"), dict) else {}
            author = str(u.get("nickname") or "")
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url or "").query)
        kw = (qs.get("keyword") or [""])[0].strip()
        if kw:
            title = f"搜索：{kw}（{count} 篇）"
        else:
            title = f"推荐流（{count} 篇）"

    elif entity_type in ("comment_list", "sub_comments"):
        cmts = data.get("comments") if isinstance(data, dict) and isinstance(data.get("comments"), list) else []
        count = len(cmts)
        first_txt = ""
        if cmts and isinstance(cmts[0], dict):
            first_txt = str(cmts[0].get("content") or "").strip()[:36]
            u = cmts[0].get("user") if isinstance(cmts[0].get("user"), dict) else {}
            author = str(u.get("nickname") or "")
            cover = _pick_first_img_url(u)
        prefix = "二级评论" if entity_type == "sub_comments" else "评论列表"
        title = f"{prefix} ({count} 条){' · ' + first_txt if first_txt else ''}"

    elif entity_type in ("user_info", "user_profile"):
        if isinstance(data, dict):
            author = str(data.get("nickname") or data.get("name") or "")
            title = f"用户：{author or entity_id}"
            cover = _pick_first_img_url(data)
            count = 1

    elif entity_type == "user_list":
        users = data.get("users") if isinstance(data, dict) and isinstance(data.get("users"), list) else []
        count = len(users)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url or "").query)
        kw = (qs.get("keyword") or [""])[0].strip()
        title = f"用户搜索：{kw or entity_id}（{count} 人）"
        if users and isinstance(users[0], dict):
            cover = _pick_first_img_url(users[0])
            author = str(users[0].get("nickname") or "")

    if not title:
        path = urllib.parse.urlsplit(url or "").path or entity_id or entity_type
        title = f"{path} ({entity_id})" if entity_id and entity_id != path else path
    return title[:120], cover[:1024], author[:64], int(count)


class ConsoleCacheDB:
    """Thread-safe SQLite response & entity cache for app-web."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self._lock = threading.Lock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        if not self._initialized:
            self._init_schema(conn)
            self._initialized = True
        return conn

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS api_cache (
                cache_key TEXT PRIMARY KEY,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL DEFAULT '',
                cover_url TEXT NOT NULL DEFAULT '',
                author_name TEXT NOT NULL DEFAULT '',
                item_count INTEGER NOT NULL DEFAULT 0,
                method TEXT NOT NULL DEFAULT 'GET',
                url TEXT NOT NULL DEFAULT '',
                cluster TEXT NOT NULL DEFAULT 'cn',
                session_name TEXT NOT NULL DEFAULT '',
                status INTEGER NOT NULL DEFAULT 200,
                size_bytes INTEGER NOT NULL DEFAULT 0,
                response_json TEXT NOT NULL,
                request_headers_json TEXT NOT NULL DEFAULT '{}',
                response_headers_json TEXT NOT NULL DEFAULT '{}',
                fetched_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_api_cache_entity
                ON api_cache (entity_type, entity_id);
            CREATE INDEX IF NOT EXISTS idx_api_cache_updated
                ON api_cache (updated_at DESC);
            """
        )
        conn.commit()

    def put(
        self,
        *,
        cache_key: str,
        entity_type: str,
        entity_id: str,
        method: str,
        url: str,
        cluster: str,
        session_name: str,
        status: int,
        resp_json: dict[str, Any],
        request_headers: dict[str, Any] | None = None,
        response_headers: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        title, cover_url, author_name, item_count = extract_display_metadata(
            entity_type, entity_id, url, resp_json
        )
        raw_str = json.dumps(resp_json, ensure_ascii=False, separators=(",", ":"))
        req_h_str = json.dumps(sanitize_headers_for_cache(request_headers), ensure_ascii=False)
        resp_h_str = json.dumps(sanitize_headers_for_cache(response_headers), ensure_ascii=False)
        size_bytes = len(raw_str.encode("utf-8"))

        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "SELECT fetched_at, hit_count FROM api_cache WHERE cache_key = ?",
                    (cache_key,),
                )
                prev = cur.fetchone()
                fetched_at = float(prev["fetched_at"]) if prev else now
                hit_count = int(prev["hit_count"]) if prev else 0
                conn.execute(
                    """
                    INSERT INTO api_cache (
                        cache_key, entity_type, entity_id, title, cover_url, author_name,
                        item_count, method, url, cluster, session_name, status, size_bytes,
                        response_json, request_headers_json, response_headers_json,
                        fetched_at, updated_at, hit_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cache_key) DO UPDATE SET
                        entity_type = excluded.entity_type,
                        entity_id = excluded.entity_id,
                        title = excluded.title,
                        cover_url = excluded.cover_url,
                        author_name = excluded.author_name,
                        item_count = excluded.item_count,
                        method = excluded.method,
                        url = excluded.url,
                        cluster = excluded.cluster,
                        session_name = excluded.session_name,
                        status = excluded.status,
                        size_bytes = excluded.size_bytes,
                        response_json = excluded.response_json,
                        request_headers_json = excluded.request_headers_json,
                        response_headers_json = excluded.response_headers_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        cache_key, entity_type, entity_id, title, cover_url, author_name,
                        item_count, (method or "GET").upper(), url, cluster or "cn",
                        session_name or "", int(status or 200), size_bytes,
                        raw_str, req_h_str, resp_h_str, fetched_at, now, hit_count,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

        return {
            "saved": True,
            "cache_key": cache_key,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "title": title,
            "size_bytes": size_bytes,
            "updated_at": now,
        }

    def get(self, cache_key: str, *, increment_hit: bool = True) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM api_cache WHERE cache_key = ?",
                    (cache_key,),
                ).fetchone()
                if row is None:
                    return None
                hit_count = int(row["hit_count"])
                if increment_hit:
                    hit_count += 1
                    conn.execute(
                        "UPDATE api_cache SET hit_count = ? WHERE cache_key = ?",
                        (hit_count, cache_key),
                    )
                    conn.commit()
                now = time.time()
                return {
                    "cache_key": row["cache_key"],
                    "entity_type": row["entity_type"],
                    "entity_id": row["entity_id"],
                    "title": row["title"],
                    "cover_url": row["cover_url"],
                    "author_name": row["author_name"],
                    "item_count": int(row["item_count"]),
                    "method": row["method"],
                    "url": row["url"],
                    "cluster": row["cluster"],
                    "session_name": row["session_name"],
                    "status": int(row["status"]),
                    "size_bytes": int(row["size_bytes"]),
                    "json": json.loads(row["response_json"]),
                    "raw_text": row["response_json"],
                    "request_headers": json.loads(row["request_headers_json"] or "{}"),
                    "response_headers": json.loads(row["response_headers_json"] or "{}"),
                    "fetched_at": float(row["fetched_at"]),
                    "updated_at": float(row["updated_at"]),
                    "age_seconds": max(0, int(now - float(row["updated_at"]))),
                    "hit_count": hit_count,
                }
            finally:
                conn.close()

    def lookup_batch(
        self,
        *,
        note_ids: list[str] | None = None,
        user_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        nids = [str(x).strip() for x in (note_ids or []) if str(x).strip()][:200]
        uids = [str(x).strip() for x in (user_ids or []) if str(x).strip()][:200]
        notes_map: dict[str, dict[str, Any]] = {}
        users_map: dict[str, dict[str, Any]] = {}
        now = time.time()

        with self._lock:
            conn = self._connect()
            try:
                if nids:
                    ph = ",".join("?" for _ in nids)
                    rows = conn.execute(
                        f"""
                        SELECT cache_key, entity_type, entity_id, updated_at, item_count, hit_count
                        FROM api_cache
                        WHERE entity_type IN ('note_detail', 'comment_list')
                          AND entity_id IN ({ph})
                        ORDER BY updated_at DESC
                        """,
                        nids,
                    ).fetchall()
                    for r in rows:
                        nid = r["entity_id"]
                        rec = notes_map.setdefault(nid, {})
                        if r["entity_type"] == "note_detail" and not rec.get("has_detail"):
                            rec["has_detail"] = True
                            rec["detail_key"] = r["cache_key"]
                            rec["detail_updated_at"] = float(r["updated_at"])
                            rec["detail_age_s"] = max(0, int(now - float(r["updated_at"])))
                            rec["detail_images"] = int(r["item_count"])
                        elif r["entity_type"] == "comment_list" and not rec.get("has_comments"):
                            rec["has_comments"] = True
                            rec["comments_key"] = r["cache_key"]
                            rec["comments_updated_at"] = float(r["updated_at"])
                            rec["comments_age_s"] = max(0, int(now - float(r["updated_at"])))
                            rec["comments_count"] = int(r["item_count"])

                if uids:
                    ph = ",".join("?" for _ in uids)
                    rows = conn.execute(
                        f"""
                        SELECT cache_key, entity_id, updated_at, title
                        FROM api_cache
                        WHERE entity_type = 'user_info'
                          AND entity_id IN ({ph})
                        """,
                        uids,
                    ).fetchall()
                    for r in rows:
                        users_map[r["entity_id"]] = {
                            "key": r["cache_key"],
                            "updated_at": float(r["updated_at"]),
                            "age_s": max(0, int(now - float(r["updated_at"]))),
                            "title": r["title"],
                        }
            finally:
                conn.close()

        return {"notes": notes_map, "users": users_map}

    def list_items(
        self,
        *,
        q: str = "",
        entity_type: str = "",
        limit: int = 80,
    ) -> dict[str, Any]:
        lim = max(1, min(int(limit if limit is not None else 80), 300))
        clauses: list[str] = []
        params: list[Any] = []
        et = (entity_type or "").strip()
        if et and et != "all":
            if et == "comment":
                clauses.append("entity_type IN ('comment_list', 'sub_comments')")
            elif et == "user":
                clauses.append("entity_type IN ('user_info', 'user_profile', 'user_list')")
            else:
                clauses.append("entity_type = ?")
                params.append(et)
        q_clean = (q or "").strip()
        if q_clean:
            q_esc = (
                q_clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            )
            like = f"%{q_esc}%"
            clauses.append(
                "(title LIKE ? ESCAPE '\\' OR author_name LIKE ? ESCAPE '\\' "
                "OR entity_id LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like, like, like])
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        now = time.time()

        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"""
                    SELECT cache_key, entity_type, entity_id, title, cover_url, author_name,
                           item_count, method, url, cluster, session_name, status, size_bytes,
                           fetched_at, updated_at, hit_count
                    FROM api_cache
                    {where_sql}
                    ORDER BY updated_at DESC
                    LIMIT ?
                    """,
                    [*params, lim],
                ).fetchall()
                tot = conn.execute(
                    "SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes FROM api_cache"
                ).fetchone()
                by_type_rows = conn.execute(
                    "SELECT entity_type, COUNT(*) AS cnt FROM api_cache GROUP BY entity_type"
                ).fetchall()
            finally:
                conn.close()

        items = [
            {
                "cache_key": r["cache_key"],
                "entity_type": r["entity_type"],
                "entity_id": r["entity_id"],
                "title": r["title"],
                "cover_url": r["cover_url"],
                "author_name": r["author_name"],
                "item_count": int(r["item_count"]),
                "method": r["method"],
                "url": r["url"],
                "cluster": r["cluster"],
                "session_name": r["session_name"],
                "status": int(r["status"]),
                "size_bytes": int(r["size_bytes"]),
                "fetched_at": float(r["fetched_at"]),
                "updated_at": float(r["updated_at"]),
                "age_seconds": max(0, int(now - float(r["updated_at"]))),
                "hit_count": int(r["hit_count"]),
            }
            for r in rows
        ]
        db_file_size = self.db_path.stat().st_size if self.db_path.exists() else 0
        return {
            "items": items,
            "total_count": int(tot["cnt"]) if tot else 0,
            "total_bytes": int(tot["total_bytes"]) if tot else 0,
            "db_file_bytes": int(db_file_size),
            "by_type": {r["entity_type"]: int(r["cnt"]) for r in by_type_rows},
            "db_path": str(self.db_path),
        }

    def delete(self, cache_key: str) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM api_cache WHERE cache_key = ?", (cache_key,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def clear(
        self,
        *,
        entity_type: str = "",
        older_than_hours: float | None = None,
    ) -> int:
        clauses: list[str] = []
        params: list[Any] = []
        et = (entity_type or "").strip()
        if et and et != "all":
            clauses.append("entity_type = ?")
            params.append(et)
        if older_than_hours is not None and older_than_hours > 0:
            cutoff = time.time() - float(older_than_hours) * 3600.0
            clauses.append("updated_at < ?")
            params.append(cutoff)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(f"DELETE FROM api_cache {where_sql}", params)
                deleted = cur.rowcount
                conn.commit()
                return int(deleted)
            finally:
                conn.close()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                tot = conn.execute(
                    "SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes FROM api_cache"
                ).fetchone()
                return {
                    "count": int(tot["cnt"]) if tot else 0,
                    "total_bytes": int(tot["total_bytes"]) if tot else 0,
                }
            finally:
                conn.close()
