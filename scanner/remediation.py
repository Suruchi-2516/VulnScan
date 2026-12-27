"""'How to fix' snippets, one per check. Shown only when a check FAILS."""

REMEDIATION = {
    "hdr.csp": (
        "Send a Content-Security-Policy that limits where scripts can load from. Avoid "
        "'unsafe-inline', 'unsafe-eval' and '*'.\n"
        "nginx:  add_header Content-Security-Policy \"default-src 'self'\" always;\n"
        "Apache: Header always set Content-Security-Policy \"default-src 'self'\""
    ),
    "hdr.hsts": (
        "Enable HTTPS first, then tell browsers to always use it (max-age of at least 6 months).\n"
        "nginx:  add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
        "Apache: Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\""
    ),
    "hdr.xfo": (
        "Stop other sites from framing yours (clickjacking).\n"
        "nginx:  add_header X-Frame-Options \"DENY\" always;\n"
        "Apache: Header always set X-Frame-Options \"DENY\"\n"
        "Modern alternative: CSP directive  frame-ancestors 'none'"
    ),
    "tls.https": (
        "Serve the site over HTTPS with a valid certificate (free via Let's Encrypt / certbot) "
        "and redirect HTTP to HTTPS.\n"
        "nginx:  return 301 https://$host$request_uri;"
    ),
    "tls.expiry": (
        "Renew the certificate now and automate renewal.\n"
        "certbot: sudo certbot renew   (schedule it with cron or a systemd timer)"
    ),
    "tls.protocol": (
        "Disable old TLS versions.\n"
        "nginx:  ssl_protocols TLSv1.2 TLSv1.3;\n"
        "Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3"
    ),
    "disclosure.banner": (
        "Hide software names/versions so attackers learn less.\n"
        "nginx:  server_tokens off;\n"
        "Apache: ServerTokens Prod  and  ServerSignature Off\n"
        "PHP:    expose_php = Off\n"
        "WordPress: remove the generator tag (remove_action('wp_head', 'wp_generator');)"
    ),
}
