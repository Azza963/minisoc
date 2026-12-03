from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from db import DB_NAME, get_connection


def _parse_iso_utc(ts: str) -> datetime:
    """Convertit un timestamp ISO 8601 UTC (ex. '2026-12-10T06:55:46Z') en datetime UTC."""
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_iso_utc(dt: datetime) -> str:
    """Formate un datetime UTC en ISO 8601 ('YYYY-MM-DDTHH:MM:SSZ')."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cluster_by_ip(
    rows: List[sqlite3.Row],
    window_minutes: int,
    min_count: int,
) -> List[Dict[str, Any]]:
    """
    Regroupe les événements par `src_ip` sur une fenêtre glissante en minutes.
    Avance au-delà du cluster détecté pour éviter les alertes répétitives quasi identiques.
    """
    grouped: Dict[str, List[tuple[datetime, sqlite3.Row]]] = {}
    for row in rows:
        ip = row["src_ip"]
        ts = row["timestamp_utc"]
        if not ip or not ts:
            continue
        grouped.setdefault(ip, []).append((_parse_iso_utc(ts), row))

    delta = timedelta(minutes=window_minutes)
    clusters: List[Dict[str, Any]] = []

    for ip, items in grouped.items():
        items.sort(key=lambda pair: pair[0])
        total = len(items)
        idx = 0

        while idx < total:
            start_dt = items[idx][0]
            end_idx = idx
            while end_idx + 1 < total and (items[end_idx + 1][0] - start_dt) <= delta:
                end_idx += 1

            count = end_idx - idx + 1
            if count >= min_count:
                first_dt = items[idx][0]
                last_dt = items[end_idx][0]
                clusters.append(
                    {
                        "src_ip": ip,
                        "count": count,
                        "first_seen_utc": _format_iso_utc(first_dt),
                        "last_seen_utc": _format_iso_utc(last_dt),
                    }
                )
                idx = end_idx + 1
            else:
                idx += 1

    return clusters


def _make_signature(rule_name: str, src_ip: str, first_seen: str, last_seen: str) -> str:
    raw = f"{rule_name}|{src_ip}|{first_seen}|{last_seen}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def detect_ssh_bruteforce(
    conn: sqlite3.Connection,
    window_minutes: int = 5,
    min_attempts: int = 5,
) -> List[Dict[str, Any]]:
    """Détecte les tentatives SSH échouées / utilisateurs invalides répétés depuis une même IP."""
    rows = conn.execute(
        """
        SELECT id, timestamp_utc, src_ip, user_or_method, action_or_resource
        FROM events
        WHERE source_type = 'ssh'
          AND src_ip IS NOT NULL
          AND action_or_resource IN ('Failed Password', 'Failed Password (Invalid User)')
        ORDER BY timestamp_utc ASC
        """
    ).fetchall()

    now_utc = _format_iso_utc(datetime.now(timezone.utc))
    rule_name = "SSH Brute Force"
    alerts: List[Dict[str, Any]] = []

    for c in _cluster_by_ip(rows, window_minutes=window_minutes, min_count=min_attempts):
        alerts.append(
            {
                "rule_name": rule_name,
                "severity": "HIGH",
                "created_at": now_utc,
                "src_ip": c["src_ip"],
                "evidence_count": c["count"],
                "first_seen_utc": c["first_seen_utc"],
                "last_seen_utc": c["last_seen_utc"],
                "summary": (
                    f"{c['count']} échecs d'authentification SSH depuis {c['src_ip']} "
                    f"({c['first_seen_utc']} -> {c['last_seen_utc']})."
                ),
                "status": "Open",
            }
        )
    return alerts


def detect_http_404_flood(
    conn: sqlite3.Connection,
    window_minutes: int = 10,
    min_404: int = 5,
) -> List[Dict[str, Any]]:
    """Détecte une rafale de réponses HTTP 404 (scan de chemins / reconnaissance web)."""
    rows = conn.execute(
        """
        SELECT id, timestamp_utc, src_ip, user_or_method, action_or_resource, status_code
        FROM events
        WHERE source_type = 'http'
          AND src_ip IS NOT NULL
          AND status_code = 404
        ORDER BY timestamp_utc ASC
        """
    ).fetchall()

    now_utc = _format_iso_utc(datetime.now(timezone.utc))
    rule_name = "HTTP 404 Flood"
    alerts: List[Dict[str, Any]] = []

    for c in _cluster_by_ip(rows, window_minutes=window_minutes, min_count=min_404):
        alerts.append(
            {
                "rule_name": rule_name,
                "severity": "MEDIUM",
                "created_at": now_utc,
                "src_ip": c["src_ip"],
                "evidence_count": c["count"],
                "first_seen_utc": c["first_seen_utc"],
                "last_seen_utc": c["last_seen_utc"],
                "summary": (
                    f"{c['count']} réponses HTTP 404 depuis {c['src_ip']} "
                    f"({c['first_seen_utc']} -> {c['last_seen_utc']})."
                ),
                "status": "Open",
            }
        )
    return alerts


def detect_http_auth_errors(
    conn: sqlite3.Connection,
    window_minutes: int = 30,
    min_errors: int = 2,
) -> List[Dict[str, Any]]:
    """Détecte des erreurs d'accès HTTP répétées (401 Unauthorized / 403 Forbidden)."""
    rows = conn.execute(
        """
        SELECT id, timestamp_utc, src_ip, user_or_method, action_or_resource, status_code
        FROM events
        WHERE source_type = 'http'
          AND src_ip IS NOT NULL
          AND status_code IN (401, 403)
        ORDER BY timestamp_utc ASC
        """
    ).fetchall()

    now_utc = _format_iso_utc(datetime.now(timezone.utc))
    rule_name = "HTTP 401/403 Repeated Errors"
    alerts: List[Dict[str, Any]] = []

    for c in _cluster_by_ip(rows, window_minutes=window_minutes, min_count=min_errors):
        alerts.append(
            {
                "rule_name": rule_name,
                "severity": "MEDIUM",
                "created_at": now_utc,
                "src_ip": c["src_ip"],
                "evidence_count": c["count"],
                "first_seen_utc": c["first_seen_utc"],
                "last_seen_utc": c["last_seen_utc"],
                "summary": (
                    f"{c['count']} erreurs HTTP 401/403 depuis {c['src_ip']} "
                    f"({c['first_seen_utc']} -> {c['last_seen_utc']})."
                ),
                "status": "Open",
            }
        )
    return alerts


def insert_alerts_deduplicated(conn: sqlite3.Connection, alerts: List[Dict[str, Any]]) -> Dict[str, int]:
    """Insère uniquement les alertes dont la signature logique n'existe pas déjà dans `alerts`."""
    existing_rows = conn.execute(
        "SELECT rule_name, src_ip, first_seen_utc, last_seen_utc FROM alerts"
    ).fetchall()

    seen_signatures = {
        _make_signature(
            r["rule_name"],
            r["src_ip"] or "",
            r["first_seen_utc"] or "",
            r["last_seen_utc"] or "",
        )
        for r in existing_rows
    }

    inserted = 0
    skipped = 0

    with conn:
        for alert in alerts:
            sig = _make_signature(
                alert["rule_name"],
                alert["src_ip"] or "",
                alert["first_seen_utc"] or "",
                alert["last_seen_utc"] or "",
            )
            if sig in seen_signatures:
                skipped += 1
                continue

            conn.execute(
                """
                INSERT INTO alerts (
                    rule_name, severity, created_at, src_ip,
                    evidence_count, first_seen_utc, last_seen_utc, summary, status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["rule_name"],
                    alert["severity"],
                    alert["created_at"],
                    alert["src_ip"],
                    alert["evidence_count"],
                    alert["first_seen_utc"],
                    alert["last_seen_utc"],
                    alert["summary"],
                    alert["status"],
                ),
            )
            seen_signatures.add(sig)
            inserted += 1

    return {"total_found": len(alerts), "inserted": inserted, "skipped": skipped}


def run_detection(db_path: str = DB_NAME, conn: Optional[sqlite3.Connection] = None) -> Dict[str, int]:
    """Lance toutes les règles sur la base et retourne le bilan d'insertion."""
    own_conn = conn is None
    db_conn = conn if conn is not None else get_connection(db_path)
    try:
        candidates: List[Dict[str, Any]] = []
        candidates.extend(detect_ssh_bruteforce(db_conn))
        candidates.extend(detect_http_404_flood(db_conn))
        candidates.extend(detect_http_auth_errors(db_conn))
        return insert_alerts_deduplicated(db_conn, candidates)
    finally:
        if own_conn:
            db_conn.close()


if __name__ == "__main__":
    result = run_detection()
    print("Résultat corrélation :", result)