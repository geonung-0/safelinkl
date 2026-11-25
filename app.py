from datetime import datetime
import sqlite3
from scanner import analyze_url
import streamlit as st

DB_PATH = "safelink_history.db"

st.set_page_config(page_title="SafeLink 악성 링크 검사기", page_icon="🛡️")
st.title("🛡️ SafeLink 악성 홈페이지·URL 검사기")
st.caption(
    "URL 패턴, 접속 응답, HTML 폼 구조를 분석하고 SQLite에 이력을 저장합니다."
)


def init_db():
  conn = sqlite3.connect(DB_PATH)
  conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            checked_at TEXT NOT NULL,
            url TEXT NOT NULL,
            score INTEGER NOT NULL,
            verdict TEXT NOT NULL
        )
    """)
  conn.commit()
  conn.close()


def save_log(result: dict):
  conn = sqlite3.connect(DB_PATH)
  conn.execute(
      "INSERT INTO scan_logs (checked_at, url, score, verdict) VALUES (?, ?, ?,"
      " ?)",
      (
          datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
          result["url"],
          result["score"],
          result["verdict"],
      ),
  )
  conn.commit()
  conn.close()


def fetch_recent_logs(limit: int = 10) -> list[tuple]:
  conn = sqlite3.connect(DB_PATH)
  rows = conn.execute(
      "SELECT checked_at, url, score, verdict FROM scan_logs ORDER BY id DESC"
      " LIMIT ?",
      (limit,),
  ).fetchall()
  conn.close()
  return rows


init_db()

target_url = st.text_input(
    "검사할 홈페이지 URL을 입력하세요", placeholder="https://example.com"
)

if st.button("검사 시작") and target_url.strip():
  with st.spinner("URL 및 페이지 구조 분석 중..."):
    res = analyze_url(target_url)
    save_log(res)

  st.subheader(f"판정 결과: {res['verdict']} (위험 점수: {res['score']}/100)")
  col1, col2 = st.columns(2)
  col1.metric("HTTP 상태 코드", str(res["status_code"] or "연결 불가"))
  col2.metric("리다이렉트 횟수", f"{res['redirects']}회")

  st.markdown("**세부 분석 항목**")
  for r in res["reasons"]:
    st.write(f"- {r}")

st.divider()
st.subheader("최근 검사 이력 (SQLite)")

rows = fetch_recent_logs(limit=10)
if rows:
  st.dataframe(
      [
          {"검사시각": c, "URL": u, "점수": s, "판정": v}
          for c, u, s, v in rows
      ],
      use_container_width=True,
  )
else:
  st.info("아직 저장된 검사 이력이 없습니다.")