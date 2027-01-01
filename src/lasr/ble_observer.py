"""Scope-checked Bluetooth Low Energy (BLE) GATT observer for IoT/hardware hunts.

Core LASR remains stdlib-only: live BLE I/O uses the optional ``bleak`` package
when installed and fails cleanly with ``BLEUnavailable`` + install guidance
otherwise. An injectable backend supports deterministic offline testing.

Every captured GATT discovery, read, write, and notify frame is returned in a
structured format for EventStore SHA-256 evidence recording and sitemap
projection (``ble://<device>/<service>/<characteristic>``).
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import fnmatch
import re
from typing import Any, Mapping, Sequence

BLE_INSTALL_HINT = (
    "BLE observer requires optional 'bleak' package: pip install bleak "
    "(and a local Bluetooth adapter / BlueZ on Linux)"
)
BLE_ACTIONS = ("scan", "discover_gatt", "read", "write", "notify")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?:[:\-][0-9a-f]{2}){5}$", re.I)
_UUID_LIKE_RE = re.compile(r"^[0-9a-fA-F-]{4,36}$")


class BLEError(ValueError):
    """Validation or execution error in BLE observation."""


class BLEScopeError(BLEError):
    """Target BLE device is outside the run's frozen BLE scope."""


class BLEUnavailable(RuntimeError):
    """Raised when bleak / Bluetooth runtime is not installed."""


def _norm_ble_id(value: str) -> str:
    return str(value or "").strip().lower().replace("-", ":")


def ble_device_in_scope(
    device_address: str,
    scope: Sequence[str],
    *,
    device_name: str = "",
) -> bool:
    """Return True if ``device_address`` or ``device_name`` matches an explicit BLE scope entry.

    Accepted scope entries:
    - ``ble:<MAC>`` or bare MAC address ``AA:BB:CC:DD:EE:FF``
    - ``ble:<name-glob>`` (e.g. ``ble:Linkplay*``, ``ble:Device-*``)
    - ``ble:*`` (explicit wildcard BLE authorization)
    """
    addr = _norm_ble_id(device_address)
    name = str(device_name or "").strip().lower()
    for raw in scope:
        entry = str(raw or "").strip().lower()
        if not entry:
            continue
        if entry.startswith("ble://"):
            pat = entry[6:].split("/", 1)[0].strip()
        elif entry.startswith("ble:"):
            pat = entry[4:].strip()
        elif _MAC_RE.match(entry):
            pat = entry
        else:
            continue
        if not pat:
            continue
        if pat == "*":
            return True
        if addr and _norm_ble_id(pat) == addr:
            return True
        if addr and fnmatch.fnmatch(addr, _norm_ble_id(pat)):
            return True
        if name and fnmatch.fnmatch(name, pat):
            return True
    return False


def _decode_write_payload(
    *, data_hex: str = "", data_base64: str = "",
) -> bytes:
    if data_hex and data_base64:
        raise BLEError("provide either data_hex or data_base64, not both")
    if data_hex:
        cleaned = re.sub(r"[\s:_-]+", "", str(data_hex).strip())
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise BLEError(f"invalid data_hex: {exc}") from exc
    if data_base64:
        try:
            return base64.b64decode(str(data_base64).strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise BLEError(f"invalid data_base64: {exc}") from exc
    raise BLEError("write action requires data_hex or data_base64")


def _encode_frame(raw: bytes) -> dict[str, Any]:
    printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw[:256])
    return {
        "byte_length": len(raw),
        "raw_hex": raw.hex(),
        "raw_base64": base64.b64encode(raw).decode("ascii"),
        "ascii_preview": printable,
    }


def _run_bleak_action(
    action: str,
    *,
    device_address: str,
    char_uuid: str,
    payload: bytes,
    timeout: float,
    notify_seconds: float,
    with_response: bool,
) -> dict[str, Any]:
    try:
        from bleak import BleakClient, BleakScanner
    except ImportError as exc:
        raise BLEUnavailable(BLE_INSTALL_HINT) from exc

    async def _exec() -> dict[str, Any]:
        if action == "scan":
            devs = await BleakScanner.discover(timeout=timeout)
            return {
                "devices": [
                    {
                        "address": str(getattr(d, "address", "")),
                        "name": str(getattr(d, "name", "") or ""),
                        "rssi": getattr(d, "rssi", None),
                    }
                    for d in devs
                ]
            }
        async with BleakClient(device_address, timeout=timeout) as client:
            if action == "discover_gatt":
                services_out: list[dict[str, Any]] = []
                for svc in client.services:
                    chars_out = []
                    for ch in svc.characteristics:
                        chars_out.append({
                            "uuid": str(ch.uuid),
                            "handle": getattr(ch, "handle", None),
                            "properties": list(getattr(ch, "properties", []) or []),
                            "description": str(getattr(ch, "description", "") or ""),
                        })
                    services_out.append({
                        "uuid": str(svc.uuid),
                        "description": str(getattr(svc, "description", "") or ""),
                        "characteristics": chars_out,
                    })
                return {"services": services_out}
            if action == "read":
                raw = bytes(await client.read_gatt_char(char_uuid))
                return {"frame": _encode_frame(raw)}
            if action == "write":
                await client.write_gatt_char(char_uuid, payload, response=with_response)
                return {
                    "written": _encode_frame(payload),
                    "with_response": with_response,
                }
            if action == "notify":
                frames: list[dict[str, Any]] = []

                def _cb(_sender: Any, data: bytearray) -> None:
                    if len(frames) < 100:
                        frames.append(_encode_frame(bytes(data)))

                await client.start_notify(char_uuid, _cb)
                try:
                    await asyncio.sleep(max(0.2, min(notify_seconds, 30.0)))
                finally:
                    await client.stop_notify(char_uuid)
                return {"frames": frames, "frame_count": len(frames)}
            raise BLEError(f"unsupported BLE action: {action!r}")

    return asyncio.run(_exec())


def observe_ble_action(
    *,
    action: str,
    scope: Sequence[str],
    device_address: str = "",
    device_name: str = "",
    service_uuid: str = "",
    char_uuid: str = "",
    data_hex: str = "",
    data_base64: str = "",
    with_response: bool = True,
    timeout: float = 10.0,
    notify_seconds: float = 3.0,
    backend: Any = None,
) -> dict[str, Any]:
    """Execute one scope-checked BLE GATT observation action."""
    norm_action = str(action or "").strip().lower()
    if norm_action not in BLE_ACTIONS:
        raise BLEError(
            f"observe_ble action must be one of {', '.join(BLE_ACTIONS)}, got {norm_action!r}"
        )
    eff_timeout = max(1.0, min(float(timeout or 10.0), 60.0))
    eff_notify = max(0.2, min(float(notify_seconds or 3.0), 30.0))
    clean_addr = str(device_address or "").strip()
    clean_svc = str(service_uuid or "").strip()
    clean_char = str(char_uuid or "").strip()

    if norm_action != "scan":
        if not clean_addr:
            raise BLEError(f"observe_ble action={norm_action!r} requires device_address")
        if not ble_device_in_scope(clean_addr, scope, device_name=device_name):
            raise BLEScopeError(
                f"BLE device {clean_addr!r} (name={device_name!r}) is outside frozen BLE scope; "
                "add 'ble:<MAC>' or 'ble:<name*>' to run scope"
            )
    if norm_action in ("read", "write", "notify"):
        if not clean_char or not _UUID_LIKE_RE.match(clean_char):
            raise BLEError(f"observe_ble action={norm_action!r} requires a valid char_uuid")

    payload = b""
    if norm_action == "write":
        payload = _decode_write_payload(data_hex=data_hex, data_base64=data_base64)

    if backend is not None:
        raw_res = backend(
            action=norm_action,
            device_address=clean_addr,
            service_uuid=clean_svc,
            char_uuid=clean_char,
            payload=payload,
            timeout=eff_timeout,
            notify_seconds=eff_notify,
            with_response=bool(with_response),
        )
        res = dict(raw_res) if isinstance(raw_res, Mapping) else {"result": raw_res}
    else:
        res = _run_bleak_action(
            norm_action,
            device_address=clean_addr,
            char_uuid=clean_char,
            payload=payload,
            timeout=eff_timeout,
            notify_seconds=eff_notify,
            with_response=bool(with_response),
        )

    # Filter scanned devices to only report scope-allowed status cleanly
    if norm_action == "scan" and isinstance(res.get("devices"), list):
        annotated = []
        for dev in res["devices"]:
            if not isinstance(dev, Mapping):
                continue
            d_addr = str(dev.get("address") or "")
            d_name = str(dev.get("name") or "")
            annotated.append({
                **dict(dev),
                "in_scope": ble_device_in_scope(d_addr, scope, device_name=d_name),
            })
        res["devices"] = annotated
        res["device_count"] = len(annotated)

    ble_uri = (
        f"ble://{clean_addr}"
        + (f"/{clean_svc}" if clean_svc else "")
        + (f"/{clean_char}" if clean_char else "")
        if clean_addr else "ble://scan"
    )
    return {
        "source": "ble_observation",
        "action": norm_action,
        "device_address": clean_addr or None,
        "device_name": device_name or None,
        "service_uuid": clean_svc or None,
        "char_uuid": clean_char or None,
        "ble_uri": ble_uri,
        **res,
    }
