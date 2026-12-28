import ipaddress
import os
import socket
from urllib.parse import urljoin, urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request, Response

app = FastAPI()

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-encoding",
}

BLOCKED_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("BLOCKED_HOSTS", "localhost,127.0.0.1,0.0.0.0").split(",")
    if h.strip()
}

TIMEOUT_SECONDS = float(os.environ.get("PROXY_TIMEOUT", "25.0"))


def _normalize_host(raw_host: str) -> str:
    host = raw_host.strip().lower()
    if host.startswith("http://") or host.startswith("https://"):
        host = urlparse(host).netloc.lower()
    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0]
    return host.strip("[]")


def _is_blocked_host(host: str) -> bool:
    if not host or host in BLOCKED_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        for info in infos:
            ip_str = info[4][0].split("%", 1)[0]
            ip = ipaddress.ip_address(ip_str)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            ):
                return True
    except socket.gaierror:
        return False
    return False


def _rewrite_location(location: str, upstream_url: str, proxy_base: str) -> str:
    resolved = urljoin(upstream_url, location)
    parsed = urlparse(resolved)
    if not parsed.netloc:
        return location
    target_host = _normalize_host(parsed.netloc)
    path = parsed.path.lstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    fragment = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{proxy_base}/proxy/{target_host}/{path}{query}{fragment}"


def _sanitize_set_cookie(cookie_value: str) -> str:
    parts = [p.strip() for p in cookie_value.split(";")]
    cleaned = []
    for part in parts:
        lower = part.lower()
        if lower.startswith("domain="):
            continue
        if lower == "samesite=none":
            continue
        cleaned.append(part)
    return "; ".join(cleaned)


def _build_forward_headers(request: Request, target_host: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    skip = HOP_BY_HOP_HEADERS | {"host", "content-length"}
    for k, v in request.headers.items():
        if k.lower() in skip:
            continue
        headers[k] = v
    headers["Host"] = target_host
    return headers


@app.get("/healthz")
async def healthz() -> Response:
    return Response(content="ok", media_type="text/plain")


@app.api_route(
    "/proxy/{host}/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
@app.api_route(
    "/proxy/{host}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
async def dynamic_proxy(host: str, request: Request, path: str = "") -> Response:
    target_host = _normalize_host(host)
    if _is_blocked_host(target_host):
        raise HTTPException(status_code=403, detail="Blocked host")

    clean_path = path.lstrip("/")
    query_str = request.url.query
    upstream_url = f"https://{target_host}/{clean_path}"
    if query_str:
        upstream_url = f"{upstream_url}?{query_str}"

    body = await request.body()
    forward_headers = _build_forward_headers(request, target_host)

    forwarded_proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    forwarded_host = request.headers.get("x-forwarded-host") or request.headers.get(
        "host", request.url.netloc
    )
    proxy_base = f"{forwarded_proto}://{forwarded_host}".rstrip("/")

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(TIMEOUT_SECONDS),
        ) as client:
            upstream_resp = await client.request(
                method=request.method,
                url=upstream_url,
                headers=forward_headers,
                content=body if body else None,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Upstream error: {exc}") from exc

    resp_headers: dict[str, str] = {}
    set_cookies: list[str] = []

    for k, v in upstream_resp.headers.multi_items():
        lk = k.lower()
        if lk in HOP_BY_HOP_HEADERS:
            continue
        if lk == "location":
            resp_headers[k] = _rewrite_location(v, str(upstream_resp.url), proxy_base)
        elif lk == "set-cookie":
            set_cookies.append(_sanitize_set_cookie(v))
        else:
            resp_headers[k] = v

    response = Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        headers=resp_headers,
    )
    for cookie in set_cookies:
        response.headers.append("set-cookie", cookie)
    return response
