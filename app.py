
from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path
from typing import Any

import streamlit as st

from scanner import URLValidationError, analyze_url

# 기본 경로 및 SQLite 데이터베이스 경로 설정
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "safelink_history.db"

# Streamlit 페이지 설정
st.set_page_config(page_title="SafeLink URL Threat Analyzer", page_icon="🛡️", layout="wide")


# SQLite 데이터베이스 연결
def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


# 검사 이력 테이블 생성
def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                checked_at TEXT NOT NULL,
                original_url TEXT NOT NULL,
                final_url TEXT,
                score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                status_code INTEGER,
                redirects INTEGER NOT NULL DEFAULT 0,
                reasons_json TEXT NOT NULL DEFAULT '[]'
            )"""
        )


# URL 검사 결과를 SQLite에 저장
def save_log(result: dict[str, Any]) -> None:
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO scan_logs
            (checked_at, original_url, final_url, score, verdict, status_code, redirects, reasons_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                result["checked_at"], result["original_url"], result["final_url"],
                result["score"], result["verdict"], result["status_code"],
                result["redirects"], json.dumps(result["reasons"], ensure_ascii=False),
            ),
        )


# 최근 검사 이력 조회
def fetch_recent_logs(limit: int = 10) -> list[sqlite3.Row]:
    with get_connection() as conn:
        return conn.execute(
            "SELECT checked_at, original_url, score, verdict FROM scan_logs ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 100)),),
        ).fetchall()


# 기존 데이터베이스의 검사 이력을 새 데이터베이스로 이전
def migrate_legacy_history() -> None:
    """Import records from the original root-level DB once, if present."""
    legacy_path = BASE_DIR / "safelink_history.db"
    if not legacy_path.exists() or legacy_path.resolve() == DB_PATH.resolve():
        return
    try:
        with sqlite3.connect(legacy_path) as old_conn:
            columns = {row[1] for row in old_conn.execute("PRAGMA table_info(scan_logs)")}
            required = {"checked_at", "url", "score", "verdict"}
            if not required.issubset(columns):
                return
            old_rows = old_conn.execute(
                "SELECT checked_at, url, score, verdict FROM scan_logs ORDER BY id"
            ).fetchall()
        with get_connection() as new_conn:
            current_count = new_conn.execute("SELECT COUNT(*) FROM scan_logs").fetchone()[0]
            if current_count == 0 and old_rows:
                new_conn.executemany(
                    """INSERT INTO scan_logs
                    (checked_at, original_url, final_url, score, verdict, status_code, redirects, reasons_json)
                    VALUES (?, ?, NULL, ?, ?, NULL, 0, '[]')""",
                    old_rows,
                )
    except sqlite3.Error:
        logging.exception("Could not migrate the legacy SafeLink database")


# 데이터베이스 초기화 및 기존 검사 이력 이전
init_db()
migrate_legacy_history()

# SafeLink 메인 화면
st.title("🛡️ SafeLink")
st.caption("URL 구조와 제한된 페이지 신호를 분석하는 오픈소스 교육용 도구입니다. 낮은 위험도는 안전을 보장하지 않습니다.")

# URL 입력 및 검사 실행 폼
with st.form("scan_form"):
    target_url = st.text_input("검사할 URL", placeholder="https://example.com")
    submitted = st.form_submit_button("URL 검사", type="primary")

# URL 검사 실행 및 결과 출력
if submitted:
    try:
        with st.spinner("URL을 검증하고 분석하고 있습니다..."):
            result = analyze_url(target_url)
            save_log(result)

        st.subheader(result["verdict"])
        score_col, status_col, redirect_col, duration_col = st.columns(4)
        score_col.metric("위험 점수", f'{result["score"]}/100')
        status_col.metric("HTTP 상태", result["status_code"] or "확인 불가")
        redirect_col.metric("리다이렉트", f'{result["redirects"]}회')
        duration_col.metric("분석 시간", f'{result["duration_ms"]} ms')

        st.write("**입력 URL:**", result["original_url"])
        st.write("**최종 URL:**", result["final_url"])
        st.markdown("**분석 근거**")

        for reason in result["reasons"]:
            st.write(f"- {reason}")

        # 리다이렉트 경로 상세 정보
        if result["redirect_chain"]:
            with st.expander("리다이렉트 경로"):
                for item in result["redirect_chain"]:
                    st.code(item)

    except URLValidationError as exc:
        st.error(str(exc))
    except Exception as exc:  # UI boundary: keep diagnostics out of the public page.
        logging.exception("Unexpected error while scanning a URL")
        st.error(f"검사 중 예상하지 못한 오류가 발생했습니다: {type(exc).__name__}")

# 최근 검사 이력 출력
st.divider()
st.subheader("최근 검사 이력")
rows = fetch_recent_logs()

if rows:
    st.dataframe(
        [{"검사 시각(UTC)": row["checked_at"], "URL": row["original_url"], "점수": row["score"], "판정": row["verdict"]} for row in rows],
        use_container_width=True,
        hide_index=True,
    )
else:
    st.info("저장된 검사 이력이 없습니다.")
