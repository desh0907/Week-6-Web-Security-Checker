# Week 6: Web Security Assessment Tool for an Authorized Lab

A beginner-friendly, non-destructive Python web security checker built for the **InternNova Cyber Security Internship (Week 6 Capstone)**.

## Features
- Checks HTTPS / transport encryption
- Audits missing HTTP security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `HSTS`, `Referrer-Policy`)
- Detects server/technology banner disclosure (`Server`, `X-Powered-By`)
- Checks `Set-Cookie` security flags (`HttpOnly`, `Secure`, `SameSite`)
- Checks enabled HTTP methods via `OPTIONS`
- Generates a formatted HTML report (`security_report.html`)

## Usage
```bash
python web_checker.py
## Sample Report Screenshot
![Authorized Web Security Assessment Report](report_preview.jpg)
