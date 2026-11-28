import time
import requests
from urllib.parse import urljoin


class APIScanner:

    def __init__(self, base_url, endpoints, session=None, delay=0.2):
        self.base_url = base_url.rstrip("/")
        self.endpoints = endpoints          # list of "METHOD /path"
        self.session = session or requests.Session()
        self.delay = delay
        self.vulnerabilities = []
        self.vuln_set = set()
        self.vuln_callback = None

    def add_vuln(self, vuln_type, url, severity, detail="", log=None):
        key = f"{vuln_type}:{url}"
        if key in self.vuln_set:
            return
        self.vuln_set.add(key)
        vuln = {"type": vuln_type, "url": url,
                "severity": severity, "detail": detail}
        self.vulnerabilities.append(vuln)
        if self.vuln_callback:
            self.vuln_callback(vuln)
        if log:
            log(f"[VULN] {vuln_type} -> {url}")

    def _request(self, method, url, params=None, body=None):
        time.sleep(self.delay)
        try:
            return self.session.request(
                method, url, params=params, json=body, timeout=15
            )
        except Exception:
            return None

    def scan(self, log):
        for ep in self.endpoints:
            parts = ep.strip().split(maxsplit=1)
            if len(parts) != 2:
                continue
            method, path = parts[0].upper(), parts[1]
            path = path.replace("{id}", "1")
            url = urljoin(self.base_url + "/", path.lstrip("/"))
            log(f"[API] {method} {url}")

            self.test_sqli(method, url, log)
            self.test_xss(method, url, log)
        return self.vulnerabilities

    def _send(self, method, url, value):
        """Put the test value in query (GET/DELETE) or JSON body (others)."""
        if method in ("GET", "DELETE", "HEAD"):
            return self._request(method, url, params={"id": value})
        return self._request(method, url, body={"id": value, "q": value})

    # Educational/testing only - use on authorized targets
    def test_sqli(self, method, url, log):
        t0 = time.time()
        base = self._send(method, url, "1")
        normal = time.time() - t0
        if base is None:
            return

        for payload in ["' OR SLEEP(5)--", "'; WAITFOR DELAY '0:0:5'--",
                        "' OR pg_sleep(5)--"]:
            t0 = time.time()
            resp = self._send(method, url, payload)
            elapsed = time.time() - t0
            if resp is not None and elapsed >= normal + 4:
                self.add_vuln(
                    "SQL Injection", url, "Critical",
                    f"Time-based via {method} id={payload} ({elapsed:.1f}s)",
                    log)
                return

    # Educational/testing only
    def test_xss(self, method, url, log):
        payload = "<script>alert(1)</script>"
        resp = self._send(method, url, payload)
        if resp is None:
            return
        ctype = resp.headers.get("Content-Type", "")
        # JSON reflection is usually not exploitable -> only flag HTML
        if "text/html" in ctype and payload in resp.text:
            self.add_vuln("Reflected XSS", url, "High",
                          f"Reflected via {method}", log)