"""Offline tests for APP4 OTA verification, Digest auth, UpdateEntity, and OptionsFlow."""

import hashlib
import json
from unittest.mock import patch

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er

from custom_components.better_ups_card import DOMAIN
from custom_components.better_ups_card.config_flow import BetterUpsFlow, BetterUpsOptionsFlow
from custom_components.better_ups_card.diagnostics import async_get_config_entry_diagnostics
from custom_components.better_ups_card.ota import (
    APP_REALM,
    CAPSULE_DOMAIN,
    GITHUB_RELEASES_URL,
    PAGES_LATEST_URL,
    RECOVERY_REALM,
    OtaError,
    ReleaseInfo,
    _card_get_status,
    _card_post,
    build_digest_authorization,
    download_release_capsule,
    fetch_latest_release,
    install_firmware,
    parse_capsule,
    parse_digest_challenge,
    parse_ota_manifest,
    verify_capsule_against_board,
)
from custom_components.better_ups_card.update import BetterUpsFirmwareUpdateEntity

from .helpers import DEVICE, TEST_WEB_PASSWORD, make_entry

TEST_TOKEN = "ghp_synthetic_test_token"
TEST_RECOVERY_PASSWORD = "recovery-secret"


def _keypair():
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes_raw().hex()
    return priv, pub_hex


def _make_capsule(
    payload: bytes = b"fake-app-payload",
    *,
    version: int = 200,
    family: int = 1,
    required: int = 1,
    signed: bool = True,
    stable: bool = True,
    priv: Ed25519PrivateKey | None = None,
) -> bytes:
    header = bytearray(b"\xff" * 256)
    header[:4] = b"APP4"
    header[4:8] = version.to_bytes(4, "little")
    header[8:12] = len(payload).to_bytes(4, "little")
    header[12:16] = family.to_bytes(4, "little")
    header[16:20] = required.to_bytes(4, "little")
    header[20:24] = (4).to_bytes(4, "little")
    header[24:28] = (1).to_bytes(4, "little")
    header[28] = 1 if signed else 0
    header[29] = 1 if (signed and stable) else 0
    header[30:32] = b"\x00\x00"
    header[32:64] = hashlib.sha256(payload).digest()
    header[64:128] = b"\x00" * 64
    header[128:224] = b"\x00" * 96
    if signed:
        assert priv is not None
        message = CAPSULE_DOMAIN + bytes(header[:64]) + b"\x00" * 32
        header[64:128] = priv.sign(message)
    return bytes(header) + payload


def _make_manifest(
    raw: bytes,
    *,
    firmware_version: str = "0.2.1",
    signed: bool = True,
    stable: bool = True,
    family: int = 1,
    required: int = 1,
) -> dict:
    payload_sha = hashlib.sha256(raw[256:]).hexdigest()
    capsule_sha = hashlib.sha256(raw).hexdigest()
    return {
        "schema": 1,
        "repository": "GeorgeHahn/better-ups-card",
        "firmware_version": firmware_version,
        "version": 201,
        "channel": "stable" if stable else "development",
        "hardware_family": family,
        "hardware_revision": "0.2",
        "required_capabilities": required,
        "app": {
            "file": "app.fw",
            "size": len(raw),
            "capsule_sha256": capsule_sha,
            "payload_sha256": payload_sha,
            "signed": signed,
            "stable": stable,
            "layout": 4,
            "abi": 1,
        },
    }


def _make_release(raw: bytes, **kwargs) -> ReleaseInfo:
    manifest = _make_manifest(raw, **kwargs)
    return parse_ota_manifest(
        manifest,
        download_url="https://georgehahn.github.io/better-ups-card/ota/app.fw",
        release_url="https://github.com/GeorgeHahn/better-ups-card/releases/tag/fw-v0.2.1",
    )


def _digest_header(realm: str, *, qop: bool = True, opaque: str | None = None) -> str:
    parts = [f'realm="{realm}"', 'nonce="n123"', "algorithm=SHA-256"]
    if qop:
        parts.append('qop="auth"')
    if opaque is not None:
        parts.append(f'opaque="{opaque}"')
    return "Digest " + ", ".join(parts)


def test_parse_capsule_valid_and_invalid():
    priv, _ = _keypair()
    signed_raw = _make_capsule(priv=priv)
    cap = parse_capsule(signed_raw)
    assert cap.signed and cap.stable and cap.family == 1 and cap.length == 16

    unsigned_raw = _make_capsule(signed=False, stable=False)
    ucap = parse_capsule(unsigned_raw)
    assert not ucap.signed and not ucap.stable

    with pytest.raises(OtaError) as exc:
        parse_capsule(b"short")
    assert exc.value.key == "invalid_capsule"

    bad_magic = bytearray(signed_raw)
    bad_magic[:4] = b"RCV4"
    with pytest.raises(OtaError, match="invalid_capsule"):
        parse_capsule(bytes(bad_magic))

    bad_len = bytearray(signed_raw)
    bad_len[8:12] = (99).to_bytes(4, "little")
    with pytest.raises(OtaError, match="invalid_capsule"):
        parse_capsule(bytes(bad_len))

    bad_unsigned_sig = bytearray(unsigned_raw)
    bad_unsigned_sig[64] = 1
    with pytest.raises(OtaError, match="invalid_capsule"):
        parse_capsule(bytes(bad_unsigned_sig))

    bad_hash = bytearray(signed_raw)
    bad_hash[-1] ^= 1
    with pytest.raises(OtaError, match="invalid_capsule"):
        parse_capsule(bytes(bad_hash))


def test_verify_capsule_against_board_policies():
    priv, pub_hex = _keypair()
    other_priv, _ = _keypair()
    signed_cap = parse_capsule(_make_capsule(priv=priv))
    unsigned_cap = parse_capsule(_make_capsule(signed=False, stable=False))
    base_status = {
        "ota_format": "APP4",
        "state": "confirmed",
        "hardware_family": 1,
        "hardware_capabilities": 3,
        "signed_only": True,
        "publisher_key": pub_hex,
    }
    assert verify_capsule_against_board(signed_cap, base_status, allow_unsigned=False) == "/update"

    with pytest.raises(OtaError, match="incompatible_hardware"):
        verify_capsule_against_board(
            signed_cap, {**base_status, "ota_format": "APP3"}, allow_unsigned=False
        )
    with pytest.raises(OtaError, match="device_busy"):
        verify_capsule_against_board(
            signed_cap, {**base_status, "state": "trial"}, allow_unsigned=False
        )
    with pytest.raises(OtaError, match="incompatible_hardware"):
        verify_capsule_against_board(
            signed_cap, {**base_status, "hardware_family": 2}, allow_unsigned=False
        )
    with pytest.raises(OtaError, match="incompatible_hardware"):
        verify_capsule_against_board(
            signed_cap, {**base_status, "hardware_capabilities": 0}, allow_unsigned=False
        )
    with pytest.raises(OtaError, match="signature_invalid"):
        verify_capsule_against_board(
            signed_cap, {**base_status, "publisher_key": "bad"}, allow_unsigned=False
        )
    wrong_cap = parse_capsule(_make_capsule(priv=other_priv))
    with pytest.raises(OtaError, match="signature_invalid"):
        verify_capsule_against_board(wrong_cap, base_status, allow_unsigned=False)
    with pytest.raises(OtaError, match="unsigned_rejected"):
        verify_capsule_against_board(unsigned_cap, base_status, allow_unsigned=True)
    open_status = {**base_status, "signed_only": False, "publisher_key": ""}
    with pytest.raises(OtaError, match="unsigned_not_allowed"):
        verify_capsule_against_board(unsigned_cap, open_status, allow_unsigned=False)
    assert (
        verify_capsule_against_board(unsigned_cap, open_status, allow_unsigned=True)
        == "/update/unsigned"
    )


def test_digest_parsing_and_authorization():
    ch = parse_digest_challenge(_digest_header(APP_REALM, opaque="abc"))
    header = build_digest_authorization(
        "admin", TEST_WEB_PASSWORD, "POST", "/update", ch, cnonce="deadbeef"
    )
    assert header.startswith("Digest ")
    assert "algorithm=SHA-256" in header
    assert "qop=auth" in header
    assert 'opaque="abc"' in header
    assert TEST_WEB_PASSWORD not in header

    ch_no_qop = parse_digest_challenge(_digest_header(APP_REALM, qop=False))
    header_no_qop = build_digest_authorization(
        "admin", TEST_WEB_PASSWORD, "GET", "/status", ch_no_qop
    )
    assert "qop=" not in header_no_qop

    for bad in [
        'Basic realm="x"',
        'Digest realm="x", nonce="n", algorithm=MD5',
        'Digest realm="x"',
        'Digest realm="x", nonce="n", qop="auth-int"',
        "Digest @invalid",
    ]:
        with pytest.raises(OtaError, match="invalid_auth"):
            parse_digest_challenge(bad)

    with pytest.raises(OtaError, match="invalid_auth"):
        build_digest_authorization("admin\r\n", "pw", "GET", "/status", ch)


def test_parse_ota_manifest_validation():
    priv, _ = _keypair()
    raw = _make_capsule(priv=priv)
    good = _make_manifest(raw)
    rel = parse_ota_manifest(good, download_url="https://example.invalid/app.fw")
    assert rel.firmware_version == "0.2.1"

    with pytest.raises(OtaError, match="invalid_manifest"):
        parse_ota_manifest({**good, "schema": 2}, download_url="https://example.invalid/app.fw")
    with pytest.raises(OtaError, match="invalid_manifest"):
        parse_ota_manifest(good, download_url="http://example.invalid/app.fw")
    with pytest.raises(OtaError, match="invalid_manifest"):
        parse_ota_manifest(
            {**good, "app": {**good["app"], "layout": 3}},
            download_url="https://example.invalid/app.fw",
        )


async def test_fetch_latest_release_pages_and_github_fallback():
    priv, _ = _keypair()
    raw = _make_capsule(priv=priv)
    manifest = _make_manifest(raw)

    def pages_ok(request: httpx.Request):
        assert str(request.url) == PAGES_LATEST_URL
        return httpx.Response(200, json=manifest)

    rel = await fetch_latest_release(transport=httpx.MockTransport(pages_ok))
    assert rel is not None and rel.firmware_version == "0.2.1" and not rel.is_api_asset

    seen_auth = {}

    def private_api(request: httpx.Request):
        url = str(request.url)
        seen_auth[url] = request.headers.get("authorization")
        if url == GITHUB_RELEASES_URL:
            return httpx.Response(
                200,
                json=[
                    {"draft": True, "tag_name": "fw-v9.9.9", "assets": []},
                    {"prerelease": True, "tag_name": "fw-v0.3.0-rc1", "assets": []},
                    {"tag_name": "hw-v0.2", "assets": []},
                    {"tag_name": "fw-v0.1.0", "assets": [{"name": "ota.json"}]},
                    {
                        "tag_name": "fw-v0.2.1",
                        "prerelease": False,
                        "html_url": "https://github.com/GeorgeHahn/better-ups-card/releases/tag/fw-v0.2.1",
                        "assets": [
                            {
                                "name": "ota.json",
                                "url": "https://api.github.com/repos/GeorgeHahn/better-ups-card/releases/assets/1",
                                "browser_download_url": "https://github.com/x/ota.json",
                            },
                            {
                                "name": "app.fw",
                                "url": "https://api.github.com/repos/GeorgeHahn/better-ups-card/releases/assets/2",
                                "browser_download_url": "https://github.com/x/app.fw",
                            },
                        ],
                    },
                ],
            )
        if url.endswith("/assets/1"):
            return httpx.Response(
                302,
                headers={"Location": "https://objects.githubusercontent.com/ota.json"},
            )
        if url == "https://objects.githubusercontent.com/ota.json":
            return httpx.Response(200, json=manifest)
        raise AssertionError(url)

    rel = await fetch_latest_release(
        github_token=TEST_TOKEN, transport=httpx.MockTransport(private_api)
    )
    assert rel is not None and rel.is_api_asset
    assert seen_auth[GITHUB_RELEASES_URL] == f"Bearer {TEST_TOKEN}"
    assert seen_auth["https://objects.githubusercontent.com/ota.json"] is None

    # Pages 404 falls back to GitHub API; empty list returns None.
    def pages_404_api_empty(request: httpx.Request):
        if str(request.url) == PAGES_LATEST_URL:
            return httpx.Response(404)
        return httpx.Response(200, json=[])

    assert await fetch_latest_release(transport=httpx.MockTransport(pages_404_api_empty)) is None

    # Disallowed redirect host is rejected.
    def bad_redirect(request: httpx.Request):
        return httpx.Response(302, headers={"Location": "https://evil.invalid/ota.json"})

    with pytest.raises(OtaError, match="release_unavailable"):
        await fetch_latest_release(
            github_token=TEST_TOKEN, transport=httpx.MockTransport(bad_redirect)
        )


async def test_fetch_latest_release_error_paths():
    def bad_status(request: httpx.Request):
        return httpx.Response(503)

    with pytest.raises(OtaError, match="release_unavailable"):
        await fetch_latest_release(
            include_prereleases=True, transport=httpx.MockTransport(bad_status)
        )

    def bad_json(request: httpx.Request):
        return httpx.Response(200, content=b"{bad")

    with pytest.raises(OtaError, match="invalid_manifest"):
        await fetch_latest_release(
            include_prereleases=True, transport=httpx.MockTransport(bad_json)
        )

    def not_list(request: httpx.Request):
        return httpx.Response(200, json={"oops": True})

    with pytest.raises(OtaError, match="invalid_manifest"):
        await fetch_latest_release(
            include_prereleases=True, transport=httpx.MockTransport(not_list)
        )

    def bad_asset_url(request: httpx.Request):
        return httpx.Response(
            200,
            json=[
                {
                    "tag_name": "fw-v0.2.1",
                    "assets": [
                        {"name": "ota.json", "browser_download_url": 123},
                        {
                            "name": "app.fw",
                            "browser_download_url": "https://example.invalid/app.fw",
                        },
                    ],
                }
            ],
        )

    with pytest.raises(OtaError, match="invalid_manifest"):
        await fetch_latest_release(
            include_prereleases=True, transport=httpx.MockTransport(bad_asset_url)
        )

    def asset_http_error(request: httpx.Request):
        if str(request.url) == GITHUB_RELEASES_URL:
            return httpx.Response(
                200,
                json=[
                    {
                        "tag_name": "fw-v0.2.1",
                        "assets": [
                            {
                                "name": "ota.json",
                                "browser_download_url": "https://example.invalid/ota.json",
                            },
                            {
                                "name": "app.fw",
                                "browser_download_url": "https://example.invalid/app.fw",
                            },
                        ],
                    }
                ],
            )
        return httpx.Response(404)

    with pytest.raises(OtaError, match="release_unavailable"):
        await fetch_latest_release(
            include_prereleases=True, transport=httpx.MockTransport(asset_http_error)
        )

    def asset_bad_json(request: httpx.Request):
        if str(request.url) == GITHUB_RELEASES_URL:
            return httpx.Response(
                200,
                json=[
                    {
                        "tag_name": "fw-v0.2.1",
                        "assets": [
                            {
                                "name": "ota.json",
                                "browser_download_url": "https://example.invalid/ota.json",
                            },
                            {
                                "name": "app.fw",
                                "browser_download_url": "https://example.invalid/app.fw",
                            },
                        ],
                    }
                ],
            )
        return httpx.Response(200, content=b"not-json")

    with pytest.raises(OtaError, match="invalid_manifest"):
        await fetch_latest_release(
            include_prereleases=True, transport=httpx.MockTransport(asset_bad_json)
        )


async def test_download_release_capsule_checks():
    priv, _ = _keypair()
    raw = _make_capsule(priv=priv)
    rel = _make_release(raw)

    got_raw, cap = await download_release_capsule(
        rel, transport=httpx.MockTransport(lambda req: httpx.Response(200, content=raw))
    )
    assert got_raw == raw and cap.payload_hash == rel.payload_sha256

    with pytest.raises(OtaError, match="release_unavailable"):
        await download_release_capsule(
            rel, transport=httpx.MockTransport(lambda req: httpx.Response(404))
        )
    with pytest.raises(OtaError, match="invalid_capsule"):
        await download_release_capsule(
            rel, transport=httpx.MockTransport(lambda req: httpx.Response(200, content=b"wrong"))
        )
    mismatched = ReleaseInfo(**{**rel.__dict__, "payload_sha256": "0" * 64})
    with pytest.raises(OtaError, match="invalid_capsule"):
        await download_release_capsule(
            mismatched, transport=httpx.MockTransport(lambda req: httpx.Response(200, content=raw))
        )

    def net_error(request: httpx.Request):
        raise httpx.ReadError("boom")

    with pytest.raises(OtaError, match="release_unavailable"):
        await download_release_capsule(rel, transport=httpx.MockTransport(net_error))

    with pytest.raises(OtaError, match="invalid_capsule"):
        await download_release_capsule(
            ReleaseInfo(**{**rel.__dict__, "download_url": "http://example.invalid/app.fw"}),
            transport=httpx.MockTransport(lambda req: httpx.Response(200, content=raw)),
        )


class _SimulatedCard:
    def __init__(
        self, raw: bytes, pub_hex: str, *, mode: str = "application", signed_only: bool = True
    ):
        self.raw = raw
        self.payload_hash = hashlib.sha256(raw[256:]).hexdigest()
        self.pub_hex = pub_hex
        self.mode = mode
        self.state = "confirmed"
        self.app_hash = "0" * 64
        self.signed_only = signed_only
        self.uptime = 0
        self.posts: list[str] = []
        self.recovery_polls = 0
        self.boot_polls = 0
        self.enter_status = 200
        self.upload_response = None
        self.confirm_status = 200
        self.stay_trial_after_confirm = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host != "192.0.2.1":
            return httpx.Response(200, content=self.raw)
        realm = APP_REALM if self.mode == "application" else RECOVERY_REALM
        if "authorization" not in request.headers:
            return httpx.Response(401, headers={"WWW-Authenticate": _digest_header(realm)})
        auth = request.headers["authorization"]
        assert "algorithm=SHA-256" in auth
        if request.method == "GET" and request.url.path == "/status":
            if self.mode == "recovery":
                self.recovery_polls += 1
                state = "confirmed" if self.recovery_polls >= 2 else "trying"
                return httpx.Response(
                    200,
                    json={
                        "mode": "recovery",
                        "state": state,
                        "ota_format": "APP4",
                        "hardware_family": 1,
                        "hardware_capabilities": 1,
                        "signed_only": self.signed_only,
                        "publisher_key": self.pub_hex,
                        "app_hash": self.app_hash,
                    },
                )
            self.boot_polls += 1
            if self.app_hash == self.payload_hash and self.boot_polls >= 2:
                self.uptime = 16
            return httpx.Response(
                200,
                json={
                    "mode": "application",
                    "state": self.state,
                    "ota_format": "APP4",
                    "hardware_family": 1,
                    "hardware_capabilities": 1,
                    "signed_only": self.signed_only,
                    "publisher_key": self.pub_hex,
                    "app_hash": self.app_hash,
                    "uptime_s": self.uptime,
                },
            )
        assert request.headers["x-requested-with"] == "better-ups-card"
        self.posts.append(request.url.path)
        if request.url.path == "/maintenance/enter":
            if self.enter_status != 200:
                return httpx.Response(self.enter_status)
            self.mode = "recovery"
            return httpx.Response(200, text="entering")
        if request.url.path in ("/update", "/update/unsigned"):
            assert request.content == self.raw
            if self.upload_response is not None:
                return self.upload_response
            self.app_hash = self.payload_hash
            self.mode = "application"
            self.state = "trial"
            self.uptime = 5
            return httpx.Response(
                200, json={"accepted": True, "transaction": 1, "hash": self.payload_hash}
            )
        if request.url.path == f"/confirm/app/{self.payload_hash}":
            if self.confirm_status != 200:
                return httpx.Response(self.confirm_status)
            if not self.stay_trial_after_confirm:
                self.state = "confirmed"
            return httpx.Response(200, text="confirmed")
        raise AssertionError(request.url.path)


async def test_install_firmware_full_signed_and_unsigned_and_shortcuts():
    priv, pub_hex = _keypair()
    raw = _make_capsule(priv=priv)
    rel = _make_release(raw)
    card = _SimulatedCard(raw, pub_hex)
    progress = []
    await install_firmware(
        "192.0.2.1",
        rel,
        web_auth=("admin", TEST_WEB_PASSWORD),
        recovery_auth=("rec", TEST_RECOVERY_PASSWORD),
        progress=progress.append,
        transport=httpx.MockTransport(card),
        poll_interval=0,
    )
    assert card.posts == ["/maintenance/enter", "/update", f"/confirm/app/{card.payload_hash}"]
    assert progress[0] == 5 and progress[-1] == 100

    # Already confirmed on target hash skips flashing.
    already = _SimulatedCard(raw, pub_hex)
    already.app_hash = already.payload_hash
    await install_firmware(
        "192.0.2.1",
        rel,
        web_auth=("admin", TEST_WEB_PASSWORD),
        recovery_auth=("admin", TEST_WEB_PASSWORD),
        transport=httpx.MockTransport(already),
        poll_interval=0,
    )
    assert already.posts == []

    # Already in recovery skips /maintenance/enter; unsigned uses /update/unsigned.
    uraw = _make_capsule(signed=False, stable=False)
    urel = _make_release(uraw, signed=False, stable=False)
    rec = _SimulatedCard(uraw, "", mode="recovery", signed_only=False)
    rec.recovery_polls = 2
    await install_firmware(
        "192.0.2.1",
        urel,
        web_auth=("admin", TEST_WEB_PASSWORD),
        recovery_auth=("admin", TEST_WEB_PASSWORD),
        allow_unsigned=True,
        transport=httpx.MockTransport(rec),
        poll_interval=0,
    )
    assert rec.posts == ["/update/unsigned", f"/confirm/app/{rec.payload_hash}"]


async def test_install_firmware_failure_modes():
    priv, pub_hex = _keypair()
    raw = _make_capsule(priv=priv)
    rel = _make_release(raw)

    busy = _SimulatedCard(raw, pub_hex)
    busy.enter_status = 409
    with pytest.raises(OtaError, match="device_busy"):
        await install_firmware(
            "192.0.2.1",
            rel,
            web_auth=("a", "p"),
            recovery_auth=("a", "p"),
            transport=httpx.MockTransport(busy),
            poll_interval=0,
        )

    bad_upload = _SimulatedCard(raw, pub_hex)
    bad_upload.upload_response = httpx.Response(500)
    with pytest.raises(OtaError, match="upload_failed"):
        await install_firmware(
            "192.0.2.1",
            rel,
            web_auth=("a", "p"),
            recovery_auth=("a", "p"),
            transport=httpx.MockTransport(bad_upload),
            poll_interval=0,
        )

    bad_upload_json = _SimulatedCard(raw, pub_hex)
    bad_upload_json.upload_response = httpx.Response(200, content=b"{bad")
    with pytest.raises(OtaError, match="upload_failed"):
        await install_firmware(
            "192.0.2.1",
            rel,
            web_auth=("a", "p"),
            recovery_auth=("a", "p"),
            transport=httpx.MockTransport(bad_upload_json),
            poll_interval=0,
        )

    wrong_hash = _SimulatedCard(raw, pub_hex)
    wrong_hash.upload_response = httpx.Response(200, json={"accepted": True, "hash": "0" * 64})
    with pytest.raises(OtaError, match="upload_failed"):
        await install_firmware(
            "192.0.2.1",
            rel,
            web_auth=("a", "p"),
            recovery_auth=("a", "p"),
            transport=httpx.MockTransport(wrong_hash),
            poll_interval=0,
        )

    bad_confirm = _SimulatedCard(raw, pub_hex)
    bad_confirm.confirm_status = 409
    with pytest.raises(OtaError, match="confirm_failed"):
        await install_firmware(
            "192.0.2.1",
            rel,
            web_auth=("a", "p"),
            recovery_auth=("a", "p"),
            transport=httpx.MockTransport(bad_confirm),
            poll_interval=0,
        )

    not_confirmed = _SimulatedCard(raw, pub_hex)
    not_confirmed.stay_trial_after_confirm = True
    with pytest.raises(OtaError, match="confirm_failed"):
        await install_firmware(
            "192.0.2.1",
            rel,
            web_auth=("a", "p"),
            recovery_auth=("a", "p"),
            transport=httpx.MockTransport(not_confirmed),
            poll_interval=0,
        )

    rec_timeout = _SimulatedCard(raw, pub_hex)
    rec_timeout.recovery_polls = -10
    with pytest.raises(OtaError, match="recovery_timeout"):
        await install_firmware(
            "192.0.2.1",
            rel,
            web_auth=("a", "p"),
            recovery_auth=("a", "p"),
            transport=httpx.MockTransport(rec_timeout),
            poll_interval=0,
            recovery_timeout=0.0,
        )

    boot_timeout = _SimulatedCard(raw, pub_hex)
    boot_timeout.boot_polls = -10
    with pytest.raises(OtaError, match="boot_timeout"):
        await install_firmware(
            "192.0.2.1",
            rel,
            web_auth=("a", "p"),
            recovery_auth=("a", "p"),
            transport=httpx.MockTransport(boot_timeout),
            poll_interval=0,
            confirm_timeout=0.0,
        )

    # Low-level _card_get_status & _card_post error handling.
    with pytest.raises(OtaError, match="invalid_auth"):
        await _card_get_status(
            "192.0.2.1", ("a", "p"), transport=httpx.MockTransport(lambda r: httpx.Response(200))
        )
    with pytest.raises(OtaError, match="wrong_realm"):
        await _card_get_status(
            "192.0.2.1",
            ("a", "p"),
            expected_realm=RECOVERY_REALM,
            transport=httpx.MockTransport(
                lambda r: httpx.Response(
                    401, headers={"WWW-Authenticate": _digest_header(APP_REALM)}
                )
            ),
        )
    with pytest.raises(OtaError, match="invalid_auth"):
        await _card_get_status(
            "192.0.2.1",
            ("a", "p"),
            transport=httpx.MockTransport(
                lambda r: httpx.Response(
                    401, headers={"WWW-Authenticate": _digest_header(APP_REALM)}
                )
            ),
        )

    def status_500(r: httpx.Request):
        if "authorization" not in r.headers:
            return httpx.Response(401, headers={"WWW-Authenticate": _digest_header(APP_REALM)})
        return httpx.Response(500)

    with pytest.raises(OtaError, match="cannot_connect"):
        await _card_get_status("192.0.2.1", ("a", "p"), transport=httpx.MockTransport(status_500))

    def status_bad_json(r: httpx.Request):
        if "authorization" not in r.headers:
            return httpx.Response(401, headers={"WWW-Authenticate": _digest_header(APP_REALM)})
        return httpx.Response(200, content=b"[]")

    with pytest.raises(OtaError, match="cannot_connect"):
        await _card_get_status(
            "192.0.2.1", ("a", "p"), transport=httpx.MockTransport(status_bad_json)
        )

    def status_net_err(r: httpx.Request):
        if "authorization" not in r.headers:
            return httpx.Response(401, headers={"WWW-Authenticate": _digest_header(APP_REALM)})
        raise httpx.ReadError("drop")

    with pytest.raises(OtaError, match="cannot_connect"):
        await _card_get_status(
            "192.0.2.1", ("a", "p"), transport=httpx.MockTransport(status_net_err)
        )

    def post_net_err(r: httpx.Request):
        if r.method == "GET":
            return httpx.Response(401, headers={"WWW-Authenticate": _digest_header(APP_REALM)})
        raise httpx.ReadError("drop")

    with pytest.raises(OtaError, match="upload_failed"):
        await _card_post(
            "192.0.2.1",
            "/maintenance/enter",
            ("a", "p"),
            expected_realm=APP_REALM,
            transport=httpx.MockTransport(post_net_err),
        )


async def test_update_entity_links_mqtt_device_and_installs(hass):
    priv, _ = _keypair()
    raw = _make_capsule(priv=priv)
    rel = _make_release(raw)

    mqtt = hass.config_entries.async_entries("mqtt")[0]
    registry = dr.async_get(hass)
    entry = make_entry(DOMAIN, {"host": "192.0.2.1"}, DEVICE)
    hass.config_entries._entries[entry.entry_id] = entry

    hass.config.components.add("mqtt")
    with (
        patch("homeassistant.config_entries.async_process_deps_reqs", return_value=None),
        patch("custom_components.better_ups_card.update.fetch_latest_release", return_value=rel),
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

    # Before MQTT creates the device, no duplicate device exists.
    assert len(registry.devices) == 0
    entity_reg = er.async_get(hass)
    ent_entry = entity_reg.async_get_entity_id("update", DOMAIN, f"{DEVICE}_firmware")
    assert ent_entry is not None
    assert entity_reg.async_get(ent_entry).device_id is None
    state = hass.states.get(ent_entry)
    assert state is not None and state.attributes["latest_version"] == "0.2.1"

    # Late MQTT device creation attaches installed_version without duplicating devices.
    mqtt_device = registry.async_get_or_create(
        config_entry_id=mqtt.entry_id,
        identifiers={("mqtt", DEVICE)},
        sw_version="0.2.0",
    )
    await hass.async_block_till_done()
    assert len(registry.devices) == 1
    assert entity_reg.async_get(ent_entry).device_id == mqtt_device.id
    state = hass.states.get(ent_entry)
    assert state.attributes["installed_version"] == "0.2.0"

    coordinator = entry.runtime_data
    entity = BetterUpsFirmwareUpdateEntity(coordinator, entry)
    entity.hass = hass
    notes = await entity.async_release_notes()
    assert notes is not None and rel.capsule_sha256 in notes
    assert entity.release_url == rel.release_url

    # Missing credentials fail cleanly with translated HomeAssistantError.
    with pytest.raises(HomeAssistantError) as exc:
        await entity.async_install(None, False)
    assert exc.value.translation_key == "credentials_required"

    # Version mismatch fails cleanly.
    with pytest.raises(HomeAssistantError) as exc:
        await entity.async_install("9.9.9", False)
    assert exc.value.translation_key == "release_unavailable"

    # Configure options and run install successfully + verify OtaError mapping.
    with patch("custom_components.better_ups_card.update.fetch_latest_release", return_value=rel):
        hass.config_entries.async_update_entry(
            entry,
            options={
                "ota_username": "admin",
                "ota_password": TEST_WEB_PASSWORD,
                "use_same_recovery_credentials": False,
                "recovery_username": "rec",
                "recovery_password": TEST_RECOVERY_PASSWORD,
                "github_token": TEST_TOKEN,
            },
        )
        await hass.async_block_till_done()
    # Diagnostics must never expose OTA credentials or tokens.
    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert TEST_WEB_PASSWORD not in json.dumps(diag)
    assert TEST_RECOVERY_PASSWORD not in json.dumps(diag)
    assert TEST_TOKEN not in json.dumps(diag)

    async def fake_install(host, release, **kwargs):
        assert host == "192.0.2.1"
        assert kwargs["web_auth"] == ("admin", TEST_WEB_PASSWORD)
        assert kwargs["recovery_auth"] == ("rec", TEST_RECOVERY_PASSWORD)
        kwargs["progress"](50)

    with (
        patch("custom_components.better_ups_card.update.install_firmware", fake_install),
        patch.object(entity, "async_write_ha_state"),
    ):
        await entity.async_install("0.2.1", False)
    assert entity.in_progress is False
    assert entity.update_percentage is None

    with (
        patch(
            "custom_components.better_ups_card.update.install_firmware",
            side_effect=OtaError("unsigned_rejected"),
        ),
        patch.object(entity, "async_write_ha_state"),
        pytest.raises(HomeAssistantError) as exc,
    ):
        await entity.async_install("0.2.1", False)
    assert exc.value.translation_key == "unsigned_rejected"

    # Coordinator translates OtaError to UpdateFailed -> data becomes None.
    with patch(
        "custom_components.better_ups_card.update.fetch_latest_release",
        side_effect=OtaError("release_unavailable"),
    ):
        await coordinator.async_refresh()
    assert coordinator.last_update_success is False
    coordinator.data = None
    assert await entity.async_release_notes() is None

    assert registry.async_get(mqtt_device.id).config_entry_id == mqtt.entry_id
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_options_flow_validation_and_persistence(hass):
    entry = make_entry(DOMAIN, {"host": "192.0.2.1"}, DEVICE)
    hass.config_entries._entries[entry.entry_id] = entry
    assert isinstance(BetterUpsFlow.async_get_options_flow(entry), BetterUpsOptionsFlow)

    flow = BetterUpsOptionsFlow()
    flow.hass = hass
    flow.handler = entry.entry_id

    result = await flow.async_step_init()
    assert result["type"] == "form" and result["step_id"] == "init"

    # Invalid colon in username.
    result = await flow.async_step_init(
        {
            "ota_username": "bad:user",
            "ota_password": "secret",
            "use_same_recovery_credentials": True,
            "allow_unsigned": False,
            "include_prereleases": False,
            "clear_ota_credentials": False,
        }
    )
    assert result["errors"] == {"base": "ota_credentials"}

    # Missing password for username.
    result = await flow.async_step_init(
        {
            "ota_username": "admin",
            "ota_password": "",
            "use_same_recovery_credentials": True,
            "allow_unsigned": False,
            "include_prereleases": False,
            "clear_ota_credentials": False,
        }
    )
    assert result["errors"] == {"base": "ota_credentials"}

    # Save valid separate credentials + token.
    result = await flow.async_step_init(
        {
            "ota_username": "admin",
            "ota_password": TEST_WEB_PASSWORD,
            "use_same_recovery_credentials": False,
            "recovery_username": "rec",
            "recovery_password": TEST_RECOVERY_PASSWORD,
            "allow_unsigned": True,
            "include_prereleases": True,
            "github_token": TEST_TOKEN,
            "clear_ota_credentials": False,
        }
    )
    assert result["type"] == "create_entry"
    assert result["data"]["ota_password"] == TEST_WEB_PASSWORD
    assert result["data"]["recovery_password"] == TEST_RECOVERY_PASSWORD
    assert result["data"]["github_token"] == TEST_TOKEN

    # Update entry options and verify blank secrets are preserved.
    hass.config_entries.async_update_entry(entry, options=result["data"])
    flow2 = BetterUpsOptionsFlow()
    flow2.hass = hass
    flow2.handler = entry.entry_id
    res2 = await flow2.async_step_init(
        {
            "ota_username": "admin",
            "ota_password": "",
            "use_same_recovery_credentials": True,
            "recovery_username": "",
            "recovery_password": "",
            "allow_unsigned": False,
            "include_prereleases": False,
            "github_token": "",
            "clear_ota_credentials": False,
        }
    )
    assert res2["type"] == "create_entry"
    assert res2["data"]["ota_password"] == TEST_WEB_PASSWORD
    assert res2["data"]["github_token"] == TEST_TOKEN
    assert res2["data"]["recovery_username"] == ""
    assert res2["data"]["recovery_password"] == ""

    # Clear all saved OTA credentials.
    res3 = await flow2.async_step_init(
        {
            "clear_ota_credentials": True,
            "allow_unsigned": False,
            "include_prereleases": False,
        }
    )
    assert res3["type"] == "create_entry"
    assert res3["data"] == {
        "use_same_recovery_credentials": True,
        "allow_unsigned": False,
        "include_prereleases": False,
    }
