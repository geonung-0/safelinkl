import re
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import requests
import tldextract

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "wallet",
    "free",
    "bonus",
    "confirm",
]


def analyze_url(raw_url: str) -> dict:
  url = raw_url.strip()
  if not url.startswith(("http://", "https://")):
    url = "http://" + url

  score = 0
  reasons = []

  parsed = urlparse(url)
  host = parsed.hostname or ""
  ext = tldextract.extract(url)

  # 1. 프로토콜 검사 hello
  if parsed.scheme != "https":
    score += 15
    reasons.append("HTTPS가 아닌 HTTP 연결 (+15)")

  # 2. IP 주소 직접 사용 여부
  if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
    score += 30
    reasons.append("도메인 대신 IP 주소 직접 사용 (+30)")

  # 3. '@' 포함 및 URL 길이
  if "@" in url:
    score += 25
    reasons.append("URL에 '@' 문자 포함 (+25)")
  if len(url) > 75:
    score += 15
    reasons.append(f"URL 길이가 김 ({len(url)}자) (+15)")

  # 4. 의심 키워드 및 과도한 서브도메인
  lower_full = url.lower()
  matched_kw = [k for k in SUSPICIOUS_KEYWORDS if k in lower_full]
  if matched_kw:
    add_pt = min(25, 10 * len(matched_kw))
    score += add_pt
    reasons.append(f"의심 키워드 발견({', '.join(matched_kw)}) (+{add_pt})")

  sub_parts = [p for p in ext.subdomain.split(".") if p]
  if len(sub_parts) >= 3:
    score += 15
    reasons.append(f"서브도메인이 많음({ext.subdomain}) (+15)")

  # 5. HTTP 응답 및 HTML 요소 검사
  status_code = None
  redirect_count = 0
  try:
    resp = requests.get(
        url,
        timeout=6,
        allow_redirects=True,
        headers={"User-Agent": "SafeLink-Scanner/1.0"},
    )
    status_code = resp.status_code
    redirect_count = len(resp.history)

    if redirect_count >= 3:
      score += 15
      reasons.append(f"리다이렉트 횟수가 많음({redirect_count}회) (+15)")

    content_type = resp.headers.get("Content-Type", "")
    if "text/html" in content_type:
      soup = BeautifulSoup(resp.text, "html.parser")
      has_pw = soup.find("input", {"type": "password"}) is not None
      external_form = False
      for form in soup.find_all("form"):
        action = form.get("action", "").strip()
        if action:
          target_url = urljoin(resp.url, action)
          target_domain = tldextract.extract(target_url).registered_domain
          current_domain = tldextract.extract(resp.url).registered_domain
          if (
              target_domain
              and current_domain
              and target_domain != current_domain
          ):
            external_form = True
            break

      if has_pw and parsed.scheme != "https":
        score += 25
        reasons.append("비암호화(HTTP) 페이지에 비밀번호 입력창 존재 (+25)")
      if external_form:
        score += 20
        reasons.append("외부 도메인으로 전송되는 Form 발견 (+20)")

  except requests.RequestException as e:
    score += 10
    reasons.append(f"페이지 접속 실패 또는 타임아웃: {type(e).__name__} (+10)")

  score = min(score, 100)
  if score >= 55:
    verdict = "위험 (Malicious)"
  elif score >= 25:
    verdict = "주의 (Suspicious)"
  else:
    verdict = "안전 (Safe)"

  return {
      "url": url,
      "score": score,
      "verdict": verdict,
      "status_code": status_code,
      "redirects": redirect_count,
      "reasons": (
          reasons if reasons else ["특이 위험 징후가 발견되지 않았습니다."]
      ),
  }
