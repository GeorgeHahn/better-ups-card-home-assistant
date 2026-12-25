"""Controller-fetched APP4 firmware OTA client with strict RFC 7616 SHA-256 Digest auth."""

import asyncio
import hashlib
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .api import ipv4

PAGE_SIZE = 256
APPLICATION_MAX = 384 * 1024
MAX_CAPSULE_SIZE = PAGE_SIZE + APPLICATION_MAX
MAX_MANIFEST_BYTES = 64 * 1024
MAX_RELEASES_BYTES = 256 * 1024
MAX_STATUS_BYTES = 8 * 1024

APP_REALM = "better-ups-card"
RECOVERY_REALM = "better-ups-card-recovery"
CAPSULE_DOMAIN = b"better-ups-card:capsule:v4\0"
TRIAL_HEALTH_SECONDS = 15

REPO_OWNER = "GeorgeHahn"
REPO_NAME = "better-ups-card"
PAGES_LATEST_URL = f"https://georgehahn.github.io/{REPO_NAME}/ota/latest.json"
GITHUB_RELEASES_URL = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/releases?per_page=10"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r'([A-Za-z0-9_-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^,\s]+))')


class OtaError(Exception):
    """A safe, translated error key; never includes response bodies or credentials."""

    def __init__(self, key: str):
        super().__init__(key)
        self.key = key


@dataclass(frozen=True)
class AppCapsule:
    """Validated layout-4 APP4 application capsule."""

    version: int
    length: int
    family: int
    required: int
    signed: bool
    stable: bool
    payload_hash: str
    header: bytes
    signature: bytes


@dataclass(frozen=True)
class ReleaseInfo:
    """Firmware release metadata parsed from ota.json."""

    firmware_version: str
    version: int
    channel: str
    hardware_family: int
    hardware_revision: str
    required_capabilities: int
    app_size: int
    capsule_sha256: str
    payload_sha256: str
    signed: bool
    stable: bool
    download_url: str
    release_url: str | None = None
    prerelease: bool = False
    is_api_asset: bool = False


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_capsule(data: bytes) -> AppCapsule:
    """Validate a 256-byte APP4 header and its payload SHA-256."""
    if len(data) < PAGE_SIZE or len(data) > MAX_CAPSULE_SIZE:
        raise OtaError("invalid_capsule")
    header = data[:PAGE_SIZE]
    if (
        header[:4] != b"APP4"
        or header[20:24] != (4).to_bytes(4, "little")
        or header[24:28] != (1).to_bytes(4, "little")
        or header[28] not in (0, 1)
        or header[29] not in (0, 1)
        or header[30:32] != b"\x00\x00"
        or header[128:224] != b"\x00" * 96
        or header[224:256] != b"\xff" * 32
    ):
        raise OtaError("invalid_capsule")
    length = int.from_bytes(header[8:12], "little")
    if length == 0 or length > APPLICATION_MAX or len(data) != PAGE_SIZE + length:
        raise OtaError("invalid_capsule")
    signed = header[28] == 1
    stable = header[29] == 1
    signature = header[64:128]
    if not signed and (stable or signature != b"\x00" * 64):
        raise OtaError("invalid_capsule")
    payload_hash = header[32:64].hex()
    if _sha256_hex(data[PAGE_SIZE:]) != payload_hash:
        raise OtaError("invalid_capsule")
    return AppCapsule(
        version=int.from_bytes(header[4:8], "little"),
        length=length,
        family=int.from_bytes(header[12:16], "little"),
        required=int.from_bytes(header[16:20], "little"),
        signed=signed,
        stable=stable,
        payload_hash=payload_hash,
        header=header,
        signature=signature,
    )


def verify_capsule_against_board(
    capsule: AppCapsule,
    status: dict,
    *,
    allow_unsigned: bool,
) -> str:
    """Verify board compatibility and signature policy; return the recovery upload route."""
    if status.get("ota_format") != "APP4":
        raise OtaError("incompatible_hardware")
    if status.get("state") != "confirmed":
        raise OtaError("device_busy")
    family = status.get("hardware_family")
    capabilities = status.get("hardware_capabilities")
    if (
        type(family) is not int
        or family <= 0
        or capsule.family != family
        or type(capabilities) is not int
        or capabilities < 0
        or (capsule.required & ~capabilities) != 0
    ):
        raise OtaError("incompatible_hardware")
    signed_only = status.get("signed_only", True)
    if not capsule.signed:
        if signed_only:
            raise OtaError("unsigned_rejected")
        if not allow_unsigned:
            raise OtaError("unsigned_not_allowed")
        return "/update/unsigned"
    publisher_hex = status.get("publisher_key", "")
    if not isinstance(publisher_hex, str) or _HEX64.fullmatch(publisher_hex) is None:
        raise OtaError("signature_invalid")
    message = CAPSULE_DOMAIN + capsule.header[:64] + b"\x00" * 32
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(publisher_hex))
        key.verify(capsule.signature, message)
    except (InvalidSignature, ValueError) as error:
        raise OtaError("signature_invalid") from error
    return "/update"


def _unescape_quoted(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def _quote_digest(value: str) -> str:
    if any(ch in value for ch in ("\r", "\n")):
        raise OtaError("invalid_auth")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def parse_digest_challenge(header: str) -> dict[str, str]:
    """Parse an RFC 7616 HTTP Digest challenge restricted to SHA-256."""
    stripped = header.strip()
    if len(stripped) < 7 or stripped[:7].lower() != "digest ":
        raise OtaError("invalid_auth")
    params: dict[str, str] = {}
    rest = stripped[7:]
    pos = 0
    while pos < len(rest):
        while pos < len(rest) and rest[pos] in " ,\t":
            pos += 1
        if pos >= len(rest):
            break
        match = _TOKEN_RE.match(rest, pos)
        if match is None:
            raise OtaError("invalid_auth")
        key = match.group(1).lower()
        value = _unescape_quoted(match.group(2)) if match.group(2) is not None else match.group(3)
        params[key] = value
        pos = match.end()
    algorithm = params.get("algorithm", "SHA-256").upper()
    if algorithm != "SHA-256" or "realm" not in params or "nonce" not in params:
        raise OtaError("invalid_auth")
    if "qop" in params:
        options = {item.strip().lower() for item in params["qop"].split(",")}
        if "auth" not in options:
            raise OtaError("invalid_auth")
    return params


def build_digest_authorization(
    username: str,
    password: str,
    method: str,
    uri: str,
    challenge: dict[str, str],
    *,
    nc: int = 1,
    cnonce: str | None = None,
) -> str:
    """Build an RFC 7616 SHA-256 Authorization header."""
    realm = challenge["realm"]
    nonce = challenge["nonce"]
    ha1 = _sha256_hex(f"{username}:{realm}:{password}".encode())
    ha2 = _sha256_hex(f"{method}:{uri}".encode())
    parts = [
        f'username="{_quote_digest(username)}"',
        f'realm="{_quote_digest(realm)}"',
        f'nonce="{_quote_digest(nonce)}"',
        f'uri="{_quote_digest(uri)}"',
        "algorithm=SHA-256",
    ]
    if "qop" in challenge:
        token = cnonce if cnonce is not None else secrets.token_hex(16)
        nc_hex = f"{nc:08x}"
        response = _sha256_hex(f"{ha1}:{nonce}:{nc_hex}:{token}:auth:{ha2}".encode())
        parts.extend(
            [
                "qop=auth",
                f"nc={nc_hex}",
                f'cnonce="{_quote_digest(token)}"',
            ]
        )
    else:
        response = _sha256_hex(f"{ha1}:{nonce}:{ha2}".encode())
    parts.append(f'response="{response}"')
    if "opaque" in challenge:
        parts.append(f'opaque="{_quote_digest(challenge["opaque"])}"')
    return "Digest " + ", ".join(parts)


async def _make_client(
    *, request_timeout: float, transport: httpx.AsyncBaseTransport | None
) -> httpx.AsyncClient:
    """Construct httpx.AsyncClient off HA's event loop to avoid blocking TLS setup."""
    return await asyncio.to_thread(
        httpx.AsyncClient,
        timeout=request_timeout,
        follow_redirects=False,
        trust_env=False,
        transport=transport,
    )


async def _stream_bounded(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
    too_large_key: str,
) -> httpx.Response:
    async with client.stream(method, url, headers=headers, content=content) as response:
        body = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=16384):
            body.extend(chunk)
            if len(body) > max_bytes:
                raise OtaError(too_large_key)
        return httpx.Response(response.status_code, headers=response.headers, content=bytes(body))


async def _probe_challenge(
    client: httpx.AsyncClient, host: str, expected_realm: str | None
) -> dict[str, str]:
    try:
        response = await _stream_bounded(
            client,
            "GET",
            f"http://{host}/status",
            max_bytes=MAX_STATUS_BYTES,
            too_large_key="cannot_connect",
        )
    except (httpx.HTTPError, TimeoutError) as error:
        raise OtaError("cannot_connect") from error
    if response.status_code != 401:
        raise OtaError("invalid_auth")
    challenge = parse_digest_challenge(response.headers.get("www-authenticate", ""))
    if expected_realm is not None and challenge["realm"] != expected_realm:
        raise OtaError("wrong_realm")
    return challenge


async def _card_get_status(
    host: str,
    auth: tuple[str, str],
    *,
    expected_realm: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[dict, str]:
    host = ipv4(host)
    async with (
        asyncio.timeout(15),
        await _make_client(request_timeout=10.0, transport=transport) as client,
    ):
        challenge = await _probe_challenge(client, host, expected_realm)
        header = build_digest_authorization(auth[0], auth[1], "GET", "/status", challenge)
        try:
            response = await _stream_bounded(
                client,
                "GET",
                f"http://{host}/status",
                max_bytes=MAX_STATUS_BYTES,
                headers={"Authorization": header},
                too_large_key="cannot_connect",
            )
        except (httpx.HTTPError, TimeoutError) as error:
            raise OtaError("cannot_connect") from error
    if response.status_code == 401:
        raise OtaError("invalid_auth")
    if response.status_code != 200:
        raise OtaError("cannot_connect")
    try:
        payload = response.json()
    except ValueError as error:
        raise OtaError("cannot_connect") from error
    if not isinstance(payload, dict):
        raise OtaError("cannot_connect")
    return payload, challenge["realm"]


async def _card_post(
    host: str,
    path: str,
    auth: tuple[str, str],
    *,
    expected_realm: str,
    content: bytes = b"",
    max_bytes: int = MAX_STATUS_BYTES,
    request_timeout: float = 45.0,
    error_key: str = "upload_failed",
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.Response:
    """Probe GET /status for a fresh nonce, then send POST exactly once."""
    host = ipv4(host)
    async with (
        asyncio.timeout(request_timeout + 10.0),
        await _make_client(request_timeout=request_timeout, transport=transport) as client,
    ):
        challenge = await _probe_challenge(client, host, expected_realm)
        header = build_digest_authorization(auth[0], auth[1], "POST", path, challenge)
        req_headers = {
            "Authorization": header,
            "X-Requested-With": "better-ups-card",
            "Content-Type": "application/octet-stream",
        }
        try:
            response = await _stream_bounded(
                client,
                "POST",
                f"http://{host}{path}",
                max_bytes=max_bytes,
                headers=req_headers,
                content=content,
                too_large_key=error_key,
            )
        except (httpx.HTTPError, TimeoutError) as error:
            raise OtaError(error_key) from error
    if response.status_code == 401:
        raise OtaError("invalid_auth")
    return response


def _is_https_url(url: str) -> bool:
    parsed = urlsplit(url)
    return parsed.scheme == "https" and bool(parsed.hostname)


def _is_redirect_host_allowed(url: str) -> bool:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and host.endswith(".githubusercontent.com")


async def _https_get(
    url: str,
    *,
    max_bytes: int,
    headers: dict[str, str] | None = None,
    github_token: str = "",
    too_large_key: str = "invalid_manifest",
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.Response:
    if not _is_https_url(url):
        raise OtaError(too_large_key)
    req_headers = dict(headers or {})
    if github_token:
        req_headers["Authorization"] = f"Bearer {github_token}"
    try:
        async with (
            asyncio.timeout(60),
            await _make_client(request_timeout=30.0, transport=transport) as client,
        ):
            response = await _stream_bounded(
                client,
                "GET",
                url,
                max_bytes=max_bytes,
                headers=req_headers,
                too_large_key=too_large_key,
            )
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location", "")
                if not _is_redirect_host_allowed(location):
                    raise OtaError("release_unavailable")
                # Never forward Authorization to a redirect target on another host.
                redirect_headers = {
                    k: v for k, v in req_headers.items() if k.lower() != "authorization"
                }
                response = await _stream_bounded(
                    client,
                    "GET",
                    location,
                    max_bytes=max_bytes,
                    headers=redirect_headers,
                    too_large_key=too_large_key,
                )
            return response
    except (httpx.HTTPError, TimeoutError) as error:
        raise OtaError("release_unavailable") from error


def parse_ota_manifest(
    data: dict,
    *,
    download_url: str,
    release_url: str | None = None,
    prerelease: bool = False,
    is_api_asset: bool = False,
) -> ReleaseInfo:
    """Validate an ota.json manifest emitted by release.yml."""
    try:
        if (
            not isinstance(data, dict)
            or data.get("schema") != 1
            or data.get("repository") != f"{REPO_OWNER}/{REPO_NAME}"
        ):
            raise ValueError
        firmware_version = data["firmware_version"]
        version = data["version"]
        channel = data["channel"]
        family = data["hardware_family"]
        revision = data.get("hardware_revision", "")
        required = data["required_capabilities"]
        app = data["app"]
        app_size = app["size"]
        capsule_sha256 = app["capsule_sha256"]
        payload_sha256 = app["payload_sha256"]
        signed = app["signed"]
        stable = app["stable"]
        if (
            not isinstance(firmware_version, str)
            or not firmware_version
            or type(version) is not int
            or version < 0
            or not isinstance(channel, str)
            or type(family) is not int
            or family <= 0
            or not isinstance(revision, str)
            or type(required) is not int
            or required < 0
            or not isinstance(app, dict)
            or type(app_size) is not int
            or not (PAGE_SIZE < app_size <= MAX_CAPSULE_SIZE)
            or not isinstance(capsule_sha256, str)
            or _HEX64.fullmatch(capsule_sha256) is None
            or not isinstance(payload_sha256, str)
            or _HEX64.fullmatch(payload_sha256) is None
            or type(signed) is not bool
            or type(stable) is not bool
            or app.get("layout") != 4
            or app.get("abi") != 1
            or not _is_https_url(download_url)
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError) as error:
        raise OtaError("invalid_manifest") from error
    return ReleaseInfo(
        firmware_version=firmware_version,
        version=version,
        channel=channel,
        hardware_family=family,
        hardware_revision=revision,
        required_capabilities=required,
        app_size=app_size,
        capsule_sha256=capsule_sha256,
        payload_sha256=payload_sha256,
        signed=signed,
        stable=stable,
        download_url=download_url,
        release_url=release_url,
        prerelease=prerelease,
        is_api_asset=is_api_asset,
    )


async def fetch_latest_release(
    *,
    include_prereleases: bool = False,
    github_token: str = "",
    transport: httpx.AsyncBaseTransport | None = None,
) -> ReleaseInfo | None:
    """Fetch the latest matching firmware release manifest (Pages first, GitHub API fallback)."""
    if not include_prereleases and not github_token:
        try:
            response = await _https_get(
                PAGES_LATEST_URL,
                max_bytes=MAX_MANIFEST_BYTES,
                too_large_key="invalid_manifest",
                transport=transport,
            )
            if response.status_code == 200:
                manifest = response.json()
                base = PAGES_LATEST_URL.rsplit("/", 1)[0]
                return parse_ota_manifest(
                    manifest,
                    download_url=f"{base}/app.fw",
                    release_url=f"https://github.com/{REPO_OWNER}/{REPO_NAME}/releases",
                    prerelease=False,
                )
        except OtaError, ValueError:
            pass

    response = await _https_get(
        GITHUB_RELEASES_URL,
        max_bytes=MAX_RELEASES_BYTES,
        headers={"Accept": "application/vnd.github+json"},
        github_token=github_token,
        too_large_key="invalid_manifest",
        transport=transport,
    )
    if response.status_code != 200:
        raise OtaError("release_unavailable")
    try:
        releases = response.json()
    except ValueError as error:
        raise OtaError("invalid_manifest") from error
    if not isinstance(releases, list):
        raise OtaError("invalid_manifest")
    for item in releases:
        if not isinstance(item, dict) or item.get("draft"):
            continue
        prerelease = bool(item.get("prerelease"))
        if prerelease and not include_prereleases:
            continue
        tag = item.get("tag_name")
        if not isinstance(tag, str) or not tag.startswith("fw-v"):
            continue
        assets = {
            asset["name"]: asset
            for asset in item.get("assets", [])
            if isinstance(asset, dict) and isinstance(asset.get("name"), str)
        }
        if "ota.json" not in assets or "app.fw" not in assets:
            continue
        manifest_asset = assets["ota.json"]
        app_asset = assets["app.fw"]
        manifest_url = (
            manifest_asset.get("url")
            if github_token
            else manifest_asset.get("browser_download_url")
        )
        app_url = app_asset.get("url") if github_token else app_asset.get("browser_download_url")
        if not isinstance(manifest_url, str) or not isinstance(app_url, str):
            raise OtaError("invalid_manifest")
        manifest_response = await _https_get(
            manifest_url,
            max_bytes=MAX_MANIFEST_BYTES,
            headers={"Accept": "application/octet-stream"} if github_token else None,
            github_token=github_token,
            too_large_key="invalid_manifest",
            transport=transport,
        )
        if manifest_response.status_code != 200:
            raise OtaError("release_unavailable")
        try:
            manifest = manifest_response.json()
        except ValueError as error:
            raise OtaError("invalid_manifest") from error
        html_url = item.get("html_url")
        return parse_ota_manifest(
            manifest,
            download_url=app_url,
            release_url=html_url if isinstance(html_url, str) else None,
            prerelease=prerelease,
            is_api_asset=bool(github_token),
        )
    return None


async def download_release_capsule(
    release: ReleaseInfo,
    *,
    github_token: str = "",
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[bytes, AppCapsule]:
    """Download app.fw and verify SHA-256, size, and APP4 header before touching any card."""
    headers = {"Accept": "application/octet-stream"} if release.is_api_asset else None
    response = await _https_get(
        release.download_url,
        max_bytes=MAX_CAPSULE_SIZE,
        headers=headers,
        github_token=github_token if release.is_api_asset else "",
        too_large_key="invalid_capsule",
        transport=transport,
    )
    if response.status_code != 200:
        raise OtaError("release_unavailable")
    raw = response.content
    if len(raw) != release.app_size or _sha256_hex(raw) != release.capsule_sha256:
        raise OtaError("invalid_capsule")
    capsule = parse_capsule(raw)
    if capsule.payload_hash != release.payload_sha256:
        raise OtaError("invalid_capsule")
    return raw, capsule


async def install_firmware(
    host: str,
    release: ReleaseInfo,
    *,
    web_auth: tuple[str, str],
    recovery_auth: tuple[str, str],
    allow_unsigned: bool = False,
    github_token: str = "",
    progress: Callable[[int], None] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    poll_interval: float = 1.0,
    recovery_timeout: float = 45.0,
    confirm_timeout: float = 75.0,
) -> None:
    """Download, verify, enter recovery, flash once, wait 15s, and confirm APP4 firmware."""

    def report(percent: int) -> None:
        if progress is not None:
            progress(percent)

    report(5)
    raw, capsule = await download_release_capsule(
        release, github_token=github_token, transport=transport
    )
    report(20)

    status, realm = await _card_get_status(host, web_auth, transport=transport)
    if realm == APP_REALM:
        if status.get("app_hash") == capsule.payload_hash and status.get("state") == "confirmed":
            report(100)
            return
        verify_capsule_against_board(capsule, status, allow_unsigned=allow_unsigned)
        enter = await _card_post(
            host,
            "/maintenance/enter",
            web_auth,
            expected_realm=APP_REALM,
            error_key="upload_failed",
            transport=transport,
        )
        if enter.status_code != 200:
            raise OtaError("device_busy")
        report(35)
        deadline = time.monotonic() + recovery_timeout
        status = {}
        while time.monotonic() < deadline:
            try:
                candidate, rec_realm = await _card_get_status(
                    host, recovery_auth, expected_realm=RECOVERY_REALM, transport=transport
                )
                if (
                    rec_realm == RECOVERY_REALM
                    and candidate.get("mode") == "recovery"
                    and candidate.get("state") == "confirmed"
                ):
                    status = candidate
                    break
            except OtaError as error:
                if error.key == "invalid_auth":
                    raise
            await asyncio.sleep(poll_interval)
        else:
            raise OtaError("recovery_timeout")
    elif realm == RECOVERY_REALM:
        status, _ = await _card_get_status(
            host, recovery_auth, expected_realm=RECOVERY_REALM, transport=transport
        )
        if status.get("mode") != "recovery":
            raise OtaError("wrong_realm")
        report(35)
    else:
        raise OtaError("wrong_realm")

    route = verify_capsule_against_board(capsule, status, allow_unsigned=allow_unsigned)
    report(50)
    upload = await _card_post(
        host,
        route,
        recovery_auth,
        expected_realm=RECOVERY_REALM,
        content=raw,
        error_key="upload_failed",
        transport=transport,
    )
    if upload.status_code != 200:
        raise OtaError("upload_failed")
    try:
        result = upload.json()
    except ValueError as error:
        raise OtaError("upload_failed") from error
    if (
        not isinstance(result, dict)
        or result.get("accepted") is not True
        or (result.get("hash") != capsule.payload_hash)
    ):
        raise OtaError("upload_failed")
    report(70)

    deadline = time.monotonic() + confirm_timeout
    while time.monotonic() < deadline:
        try:
            app_status, app_realm = await _card_get_status(
                host, web_auth, expected_realm=APP_REALM, transport=transport
            )
            if (
                app_realm == APP_REALM
                and app_status.get("mode") == "application"
                and app_status.get("app_hash") == capsule.payload_hash
                and type(app_status.get("uptime_s")) is int
                and app_status["uptime_s"] >= TRIAL_HEALTH_SECONDS
            ):
                if app_status.get("state") == "confirmed":
                    report(100)
                    return
                report(90)
                confirm = await _card_post(
                    host,
                    f"/confirm/app/{capsule.payload_hash}",
                    web_auth,
                    expected_realm=APP_REALM,
                    error_key="confirm_failed",
                    transport=transport,
                )
                if confirm.status_code != 200:
                    raise OtaError("confirm_failed")
                confirmed_status, _ = await _card_get_status(
                    host, web_auth, expected_realm=APP_REALM, transport=transport
                )
                if confirmed_status.get("state") != "confirmed":
                    raise OtaError("confirm_failed")
                report(100)
                return
        except OtaError as error:
            if error.key in ("invalid_auth", "confirm_failed"):
                raise
        await asyncio.sleep(poll_interval)
    raise OtaError("boot_timeout")
