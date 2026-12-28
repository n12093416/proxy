import ipaddress
import os
from contextlib import asynccontextmanager
from urllib.parse import urlparse
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, StreamingResponse

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}

# 선택: 쉼표로 구분해 제한하고 싶을 때만 사용 (예: "users.roblox.com,apis.roblox.com")
# 비워 두면 모든 외부 도메인 허용
ALLOWED_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("ALLOWED_HOSTS", "").split(",")
    if h.strip()
}


def _is_blocked_host(host: str) -> bool:
    h = host.lower().strip()
    if not h or h in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}:
        return True
    if ALLOWED_HOSTS and h not in ALLOWED_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.client = httpx.AsyncClient(
        timeout=httpx.Timeout(60.0, connect=10.0),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        follow_redirects=False,
    )
    try:
        yield
    finally:
        await app.state.client.aclose()


app = FastAPI(lifespan=lifespan)


@app.get("/healthz")
async def healthz():
    return PlainTextResponse("ok", status_code=200)


@app.api_route(
    "/proxy/{host}/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
async def dynamic_proxy(request: Request, host: str, path: str):
    if _is_blocked_host(host):
        return PlainTextResponse("Blocked host", status_code=403)

    client: httpx.AsyncClient = request.app.state.client
    target_url = f"https://{host}/{path}"

    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return PlainTextResponse("Invalid target", status_code=400)

    headers = {
        k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP_HEADERS
    }
    body = await request.body()

    upstream_req = client.build_request(
        method=request.method,
        url=target_url,
        params=request.query_params,
        headers=headers,
        content=body,
    )

    try:
        upstream_resp = await client.send(upstream_req, stream=True)
    except httpx.HTTPError as exc:
        return PlainTextResponse(f"Upstream error: {exc}", status_code=502)

    resp_headers = {
        k: v for k, v in upstream_resp.headers.items() if k.lower() not in HOP_BY_HOP_HEADERS
    }

    async def iter_chunks():
        try:
            async for chunk in upstream_resp.aiter_bytes():
                yield chunk
        finally:
            await upstream_resp.aclose()

    return StreamingResponse(
        iter_chunks(),
        status_code=upstream_resp.status_code,
        headers=resp_headers,
    )
