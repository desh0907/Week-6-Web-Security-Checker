import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime
import html

# Authorized lab target ONLY (never run against unauthorized websites)
DEFAULT_TARGET = "http://testasp.vulnweb.com"

SECURITY_HEADERS = {
    "Content-Security-Policy": ("Medium", "Helps prevent XSS and code injection attacks."),
    "X-Frame-Options": ("Medium", "Protects against clickjacking by restricting iframe embedding."),
    "X-Content-Type-Options": ("Low", "Prevents MIME-type sniffing attacks (should be 'nosniff')."),
    "Strict-Transport-Security": ("Medium", "Forces browsers to connect strictly over HTTPS."),
    "Referrer-Policy": ("Low", "Limits sensitive URL data sent in Referer headers."),
}

def fetch_url(url, method="GET"):
    req = urllib.request.Request(
        url,
        method=method,
        headers={"User-Agent": "InternNova-Authorized-WebChecker/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers.items()), resp.geturl()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.geturl()
    except Exception as e:
        return None, {"Error": str(e)}, url

def run_checks(target_url):
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    findings = []
    status, headers, final_url = fetch_url(target_url, method="GET")

    if status is None:
        return [{"check": "Connectivity", "severity": "High", "evidence": headers.get("Error"),
                 "impact": "Unable to reach target.", "recommendation": "Verify target URL and network connection."}], status, headers

    # Normalize header keys to lowercase for reliable lookup
    lower_headers = {k.lower(): v for k, v in headers.items()}

    # 1. Check HTTPS / Transport Encryption
    parsed = urllib.parse.urlparse(final_url)
    if parsed.scheme != "https":
        findings.append({
            "check": "Unencrypted HTTP Transport",
            "severity": "High",
            "evidence": f"Final URL uses '{parsed.scheme}://' ({final_url})",
            "impact": "Credentials, cookies, and data travel in plaintext and can be intercepted (MitM).",
            "recommendation": "Enable TLS/HTTPS, redirect HTTP to HTTPS (301), and enable HSTS."
        })

    # 2. Check Missing Security Headers
    for header, (sev, desc) in SECURITY_HEADERS.items():
        if header.lower() not in lower_headers:
            findings.append({
                "check": f"Missing Header: {header}",
                "severity": sev,
                "evidence": f"'{header}' header not present in HTTP {status} response.",
                "impact": desc,
                "recommendation": f"Configure the web server to send the '{header}' header on all responses."
            })

    # 3. Check Information Disclosure Headers
    for banner in ("server", "x-powered-by", "x-aspnet-version"):
        if banner in lower_headers:
            findings.append({
                "check": f"Information Disclosure: {banner}",
                "severity": "Low",
                "evidence": f"{banner}: {lower_headers[banner]}",
                "impact": "Reveals server/framework details that assist attacker reconnaissance.",
                "recommendation": f"Remove or obfuscate the '{banner}' header in server configuration."
            })

    # 4. Check Set-Cookie Flags
    if "set-cookie" in lower_headers:
        cookie_val = lower_headers["set-cookie"].lower()
        missing_flags = [f for f in ("httponly", "secure", "samesite") if f not in cookie_val]
        if missing_flags:
            findings.append({
                "check": "Insecure Cookie Attributes",
                "severity": "Medium",
                "evidence": f"Set-Cookie missing flags: {', '.join(missing_flags)}",
                "impact": "Cookies may be stolen via XSS or transmitted over unencrypted HTTP.",
                "recommendation": "Add HttpOnly, Secure, and SameSite=Lax/Strict flags to session cookies."
            })

    # 5. Check Allowed HTTP Methods (non-destructive OPTIONS check)
    opt_status, opt_headers, _ = fetch_url(target_url, method="OPTIONS")
    lower_opt = {k.lower(): v for k, v in opt_headers.items()}
    allow_hdr = lower_opt.get("allow", "")
    risky_methods = [m for m in ("PUT", "DELETE", "TRACE") if m in allow_hdr.upper()]
    if risky_methods:
        findings.append({
            "check": "Potentially Risky HTTP Methods Enabled",
            "severity": "Medium",
            "evidence": f"OPTIONS returned Allow: {allow_hdr}",
            "impact": "Enabled methods like PUT, DELETE, or TRACE can expand attack surface.",
            "recommendation": "Disable unnecessary HTTP methods at the web server level."
        })

    return findings, status, headers

def save_html_report(target_url, status, findings, filename="security_report.html"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    color_map = {"High": "#c0392b", "Medium": "#d35400", "Low": "#16784b"}

    rows_html = ""
    for i, f in enumerate(findings, 1):
        c = color_map.get(f["severity"], "#333")
        rows_html += f"""
        <tr>
            <td>{i}</td>
            <td><strong>{html.escape(f['check'])}</strong></td>
            <td style="color:{c}; font-weight:bold;">{html.escape(f['severity'])}</td>
            <td><code>{html.escape(str(f['evidence']))}</code></td>
            <td>{html.escape(f['impact'])}</td>
            <td>{html.escape(f['recommendation'])}</td>
        </tr>"""

    doc = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Web Security Assessment Report</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 30px; color: #222; background: #f8fafc; }}
  .card {{ background: #fff; padding: 20px; border-radius: 6px; box-shadow: 0 1px 4px rgba(0,0,0,0.1); }}
  h1 {{ color: #0f2240; margin-top: 0; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 15px; font-size: 13px; }}
  th {{ background: #0f2240; color: #fff; padding: 10px; text-align: left; }}
  td {{ border-bottom: 1px solid #cbd5e1; padding: 9px; vertical-align: top; }}
  code {{ background: #f1f5f9; padding: 2px 4px; border-radius: 3px; }}
</style>
</head>
<body>
<div class="card">
  <h1>Authorized Web Security Assessment Report</h1>
  <p><strong>Target:</strong> {html.escape(target_url)} | <strong>HTTP Status:</strong> {status} | <strong>Generated:</strong> {timestamp}</p>
  <p><strong>Analyst:</strong> Deshika N Jain | <strong>Internship:</strong> InternNova Cyber Security (Week 6 Project)</p>
  <table>
    <tr><th>#</th><th>Check / Finding</th><th>Severity</th><th>Evidence</th><th>Impact</th><th>Recommendation</th></tr>
    {rows_html}
  </table>
</div>
</body>
</html>"""
    with open(filename, "w", encoding="utf-8") as f:
        f.write(doc)
    return filename

if __name__ == "__main__":
    print("=== Authorized Lab Web Security Checker ===")
    target = input(f"Enter authorized URL [{DEFAULT_TARGET}]: ").strip() or DEFAULT_TARGET
    print(f"\n[*] Running non-destructive checks against {target} ...")
    findings, status, _ = run_checks(target)
    print(f"[+] Completed (HTTP Status: {status}) — {len(findings)} findings detected:\n")
    for idx, f in enumerate(findings, 1):
        print(f"  {idx}. [{f['severity']}] {f['check']} -> {f['evidence']}")
    out = save_html_report(target, status, findings)
    print(f"\n[+] HTML report saved to: {out}")