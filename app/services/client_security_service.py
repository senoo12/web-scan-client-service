# services/client_security_service.py

import ssl
import socket
import requests

from urllib.parse import urlparse


class ClientSecurityService:

    @staticmethod
    def analyze(url: str):

        checks = []

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True
        )

        parsed = urlparse(response.url)

        hostname = parsed.hostname

        # HTTPS Enforcement

        https_score = (
            100
            if response.url.startswith("https://")
            else 0
        )

        checks.append({
            "method": "HTTPS Enforcement",
            "percentage": https_score,
            "evidence": response.url
        })

        # SSL Certificate

        ssl_score = 0
        cert_subject = None

        try:

            context = ssl.create_default_context()

            with socket.create_connection(
                (hostname, 443),
                timeout=10
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=hostname
                ) as ssock:

                    cert = ssock.getpeercert()

                    if cert:
                        ssl_score = 100
                        cert_subject = cert.get(
                            "subject",
                            None
                        )

        except Exception:
            ssl_score = 0

        checks.append({
            "method": "SSL Certificate",
            "percentage": ssl_score,
            "evidence": str(cert_subject)
        })

        # TLS Version

        tls_score = 0
        tls_version = "Unknown"

        try:

            context = ssl.create_default_context()

            with socket.create_connection(
                (hostname, 443),
                timeout=10
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=hostname
                ) as ssock:

                    tls_version = ssock.version()

                    if tls_version == "TLSv1.3":
                        tls_score = 100

                    elif tls_version == "TLSv1.2":
                        tls_score = 80

                    elif tls_version == "TLSv1.1":
                        tls_score = 40

                    else:
                        tls_score = 20

        except Exception:
            tls_score = 0

        checks.append({
            "method": "TLS Version",
            "percentage": tls_score,
            "evidence": tls_version
        })

        # Security Headers

        required_headers = [
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy"
        ]

        found_headers = [
            header
            for header in required_headers
            if header in response.headers
        ]

        header_score = round(
            (
                len(found_headers)
                / len(required_headers)
            ) * 100,
            2
        )

        checks.append({
            "method": "Security Headers",
            "percentage": header_score,
            "evidence": found_headers
        })

        # Cookie Security

        cookie_score = 0

        cookie_header = response.headers.get(
            "Set-Cookie",
            ""
        )

        if "secure" in cookie_header.lower():
            cookie_score += 50

        if "httponly" in cookie_header.lower():
            cookie_score += 50

        checks.append({
            "method": "Cookie Security",
            "percentage": cookie_score,
            "evidence": cookie_header
        })

        average = round(
            sum(
                item["percentage"]
                for item in checks
            ) / len(checks),
            2
        )

        return {
            "average_percentage": average,
            "status": (
                "aman"
                if average >= 50
                else "tidak aman"
            ),
            "security_vendor": "Python Security Engine",
            "engine_version": "3.0.0",
            "category": "Client Side Security",
            "result": (
                "aman"
                if average >= 50
                else "tidak aman"
            ),
            "methods": checks
        }