from app.schemas import Snippet


def build(nginx: str, apache: str, nextjs: str) -> list[Snippet]:
    return [
        Snippet(server="nginx", code=nginx),
        Snippet(server="Apache", code=apache),
        Snippet(server="Next.js", code=nextjs),
    ]


def header(name: str, value: str) -> list[Snippet]:
    return build(
        f'add_header {name} "{value}" always;',
        f'Header always set {name} "{value}"',
        f'{{ key: "{name}", value: "{value}" }}',
    )


FIXES = {
    "https": build(
        "server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}",
        "<VirtualHost *:80>\n    ServerName example.com\n    Redirect permanent / https://example.com/\n</VirtualHost>",
        'async redirects() {\n    return [\n        {\n            source: "/:path*",\n            has: [{ type: "header", key: "x-forwarded-proto", value: "http" }],\n            destination: "https://example.com/:path*",\n            permanent: true,\n        },\n    ];\n}',
    ),
    "tls": [
        Snippet(server="nginx", code="ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;"),
        Snippet(server="Apache", code="SSLProtocol -all +TLSv1.2 +TLSv1.3"),
        Snippet(server="Certbot", code="certbot renew\ncertbot certificates"),
    ],
    "csp": header(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    ),
    "hsts": header("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    "frame": header("X-Frame-Options", "DENY"),
    "nosniff": header("X-Content-Type-Options", "nosniff"),
    "referrer": header("Referrer-Policy", "strict-origin-when-cross-origin"),
    "permissions": header("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    "deprecated": build(
        "proxy_hide_header Public-Key-Pins;\nproxy_hide_header Expect-CT;\nproxy_hide_header Feature-Policy;",
        "Header always unset Public-Key-Pins\nHeader always unset Expect-CT\nHeader always unset Feature-Policy",
        '{ key: "X-XSS-Protection", value: "0" }',
    ),
    "cookies": [
        Snippet(server="nginx", code="proxy_cookie_flags ~ secure httponly samesite=lax;"),
        Snippet(server="Apache", code='Header always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"'),
        Snippet(
            server="Next.js",
            code='cookies().set("__Host-session", token, {\n    secure: true,\n    httpOnly: true,\n    sameSite: "lax",\n    path: "/",\n});',
        ),
    ],
    "cors": header("Access-Control-Allow-Origin", "https://app.example.com"),
    "banner": [
        Snippet(server="nginx", code="server_tokens off;\nproxy_hide_header X-Powered-By;"),
        Snippet(server="Apache", code="ServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By"),
        Snippet(server="Next.js", code="const nextConfig = {\n    poweredByHeader: false,\n};"),
    ],
}
