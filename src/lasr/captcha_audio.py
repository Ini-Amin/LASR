"""Offline reCAPTCHA audio-challenge solver (no third-party solver service).

The flow mirrors what the widget itself does when a sighted user asks for the
audio challenge:

    anchor   -> HTML carrying ``recaptcha-token``
    reload   -> ``)]}'``-prefixed JSON whose ``rresp[1]`` is the challenge id
    payload  -> the challenge audio bytes
    userverify -> ``)]}'``-prefixed JSON whose ``rresp[3]`` is the response token

Transcription is pluggable. ``load_stt()`` looks for a local model runtime; if
none is installed the lane raises ``CaptchaAudioUnavailable`` with the install
hint instead of silently degrading. No network solver API is called: every
request goes to the reCAPTCHA hosts the widget itself uses, through the
caller's ``host_allowed`` gate.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

AUDIO_HOSTS = ("www.google.com", "www.recaptcha.net")

FRAME_PREFIX = ")]}'"
ANCHOR_TOKEN_RE = re.compile(r"""id=["']recaptcha-token["'][^>]*value=["']([^"']+)["']""", re.I)
ANCHOR_TOKEN_RE_ALT = re.compile(r"""value=["']([^"']+)["'][^>]*id=["']recaptcha-token["']""", re.I)
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0")

INSTALL_HINT = (
    "audio solving needs a local STT runtime: pip install faster-whisper "
    "(recommended, default model small.en), or openai-whisper, or vosk plus "
    "LASR_VOSK_MODEL=/path/model")


class CaptchaAudioError(RuntimeError):
    """The challenge flow failed at a known step."""


class CaptchaAudioUnavailable(CaptchaAudioError):
    """No local STT runtime is installed."""


def base_path(version: str) -> str:
    text = str(version or "").strip().lower()
    if text == "enterprise":
        return "/recaptcha/enterprise"
    return "/recaptcha/api2"


def _strip_frame(raw: bytes | str) -> str:
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    stripped = text.strip()
    if stripped.startswith(FRAME_PREFIX):
        return stripped[len(FRAME_PREFIX):]
    return stripped


def _rresp(raw: bytes | str) -> list[Any]:
    text = _strip_frame(raw)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CaptchaAudioError(
            f"challenge response is not JSON (first 120 chars: {text[:120]!r})") from exc
    if isinstance(parsed, dict) and isinstance(parsed.get("rresp"), list):
        return list(parsed["rresp"])
    return []


def parse_anchor(html: bytes | str) -> str:
    text = html.decode("utf-8", "replace") if isinstance(html, (bytes, bytearray)) else str(html)
    for pattern in (ANCHOR_TOKEN_RE, ANCHOR_TOKEN_RE_ALT):
        match = pattern.search(text)
        if match:
            return match.group(1)
    return ""


def parse_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Interpret ``reload``/``userverify`` JSON. Empty dict when unknown."""
    rresp = payload.get("rresp") if isinstance(payload, dict) else None
    if not isinstance(rresp, list):
        return {}
    challenge_id = str(rresp[1]) if len(rresp) > 1 and rresp[1] else ""
    outcome = str(rresp[3]) if len(rresp) > 3 and rresp[3] else ""
    message = str(rresp[6]) if len(rresp) > 6 and rresp[6] else ""
    return {
        "challenge_id": challenge_id,
        "result_token": outcome,
        "message": message,
        "raw_len": len(rresp),
    }


def _default_http(method: str, url: str, *, data: bytes | None = None,
                  headers: dict[str, str] | None = None,
                  timeout: float = 30.0) -> tuple[int, dict[str, str], bytes]:
    import urllib.request

    request = urllib.request.Request(url, data=data, method=method.upper(),
                                     headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return (response.status,
                    {k.lower(): v for k, v in response.headers.items()},
                    response.read())
    except urllib.error.HTTPError as exc:  # type: ignore[attr-defined]
        body = exc.read() if exc.fp else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body


def convert_audio(raw: bytes, *, suffix: str = ".mp3") -> bytes:
    """Convert challenge audio to 16 kHz mono WAV with ffmpeg when present."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return raw
    with tempfile.TemporaryDirectory(prefix="lasr-captcha-audio-") as tmp:
        source = Path(tmp) / f"challenge{suffix}"
        target = Path(tmp) / "challenge.wav"
        source.write_bytes(raw)
        proc = subprocess.run(
            [ffmpeg, "-hide_banner", "-loglevel", "error", "-y",
             "-i", str(source), "-ac", "1", "-ar", "16000",
             str(target)],
            capture_output=True, timeout=120)
        if proc.returncode != 0 or not target.exists():
            return raw
        return target.read_bytes()


class _FasterWhisper:
    def __init__(self, model: str):
        from faster_whisper import WhisperModel  # type: ignore[import-not-found]
        self._model = WhisperModel(model, device="cpu", compute_type="int8")

    def transcribe(self, wav: bytes) -> str:
        import io
        segments, _info = self._model.transcribe(io.BytesIO(wav), language="en")
        return " ".join(segment.text.strip() for segment in segments)


class _OpenAIWhisper:
    def __init__(self, model: str):
        import whisper  # type: ignore[import-not-found]
        self._model = whisper.load_model(model)

    def transcribe(self, wav: bytes) -> str:
        import io
        result = self._model.transcribe(io.BytesIO(wav), language="en")
        return str(result.get("text") or "")


class _Vosk:
    def __init__(self, model_path: str):
        import json as _json
        import wave
        import io
        from vosk import KaldiRecognizer, Model  # type: ignore[import-not-found]
        self._model = Model(model_path)
        self._recognizer_cls = KaldiRecognizer
        self._wave = wave
        self._io = io
        self._json = _json

    def transcribe(self, wav: bytes) -> str:
        with self._wave.open(self._io.BytesIO(wav), "rb") as handle:
            recognizer = self._recognizer_cls(self._model, handle.getframerate())
            while True:
                chunk = handle.readframes(4000)
                if not chunk:
                    break
                recognizer.AcceptWaveform(chunk)
            return str(self._json.loads(recognizer.FinalResult()).get("text") or "")


def load_stt(model: str = "") -> Callable[[bytes], str]:
    """Return a ``transcribe(wav_bytes) -> text`` callable.

    Order: faster-whisper, openai-whisper, vosk. ``LASR_STT`` pins a backend
    ("faster-whisper" | "whisper" | "vosk"). ``LASR_STT_MODEL`` overrides the
    model name; vosk reads ``LASR_VOSK_MODEL`` as its model directory.
    """
    preferred = os.environ.get("LASR_STT", "").strip().lower()
    # The audio challenge is requested with hl=en and the digit normaliser only
    # knows English number words, so an English-only model is the right shape.
    # Measured on synthetic digit clips: base.en 3/6, small.en 6/6. base.en
    # turns "four two nine" into "for two items." and drops digits, and a
    # dropped digit is an unrecoverable wrong answer, so small.en is the floor.
    # A model in "org/repo" form is passed to CTranslate2 verbatim, so any
    # converted faster-whisper repo works:
    #   LASR_STT_MODEL=Systran/faster-whisper-small.en
    model_name = (model or os.environ.get("LASR_STT_MODEL", "")
                  or "small.en").strip()
    candidates: list[str] = [preferred] if preferred else [
        "faster-whisper", "whisper", "vosk"]
    errors: list[str] = []
    for backend in candidates:
        try:
            engine: Any
            if backend in {"faster-whisper", "faster_whisper"}:
                engine = _FasterWhisper(model_name)
                return engine.transcribe
            if backend in {"whisper", "openai-whisper"}:
                engine = _OpenAIWhisper(model_name)
                return engine.transcribe
            if backend == "vosk":
                path = os.environ.get("LASR_VOSK_MODEL", "").strip()
                if not path:
                    errors.append("vosk: LASR_VOSK_MODEL is not set")
                    continue
                engine = _Vosk(path)
                return engine.transcribe
        except Exception as exc:  # missing module, bad model path, ...
            errors.append(f"{backend}: {type(exc).__name__}: {exc}")
            continue
    detail = "; ".join(errors) if errors else "no supported backend"
    raise CaptchaAudioUnavailable(f"{INSTALL_HINT} ({detail})")


def solve_recaptcha_audio(
    sitekey: str, *,
    version: str = "",
    host_allowed: Callable[[str], bool] | None = None,
    http: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
    stt: Callable[[bytes], str] | None = None,
    rel: str = "https://www.google.com/",
    timeout: float = 30.0,
    max_attempts: int = 3,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run the audio challenge end to end and return the response token.

    Never raises for a normal failure: the caller gets ``{"error": ...}``.
    ``host_allowed`` is consulted for every request host; when it rejects, the
    call stops with ``error="host_not_allowed"``.
    """
    key = str(sitekey or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,80}", key):
        return {"error": "invalid_sitekey"}
    fetch = http or _default_http
    base = base_path(version)
    hosts_allowed = host_allowed or (lambda host: host in AUDIO_HOSTS)

    def request(method: str, url: str, *, data: bytes | None = None,
                headers: dict[str, str] | None = None
                ) -> tuple[int, dict[str, str], bytes]:
        from urllib.parse import urlsplit
        host = (urlsplit(url).hostname or "").lower()
        if not hosts_allowed(host):
            raise CaptchaAudioError(f"host not allowed: {host or url}")
        merged = {"User-Agent": DEFAULT_USER_AGENT, **(headers or {})}
        return fetch(method, url, data=data, headers=merged, timeout=timeout)

    steps: list[str] = []
    try:
        anchor_url = (f"{rel.rstrip('/')}{base}/anchor?ar=1&k={key}"
                      "&co=" + os.environ.get("LASR_CAPTCHA_CO", "aHR0cHM6Ly93d3cuZ29vZ2xlLmNvbTo0NDM.")
                      + f"&hl=en&v={os.environ.get('LASR_CAPTCHA_V', '')}&size=invisible")
        status, _headers, body = request("GET", anchor_url)
        steps.append(f"anchor:{status}")
        token = parse_anchor(body)
        if not token:
            return {"error": "anchor_token_missing", "status": status,
                    "steps": steps, "sitekey": key}

        challenge_id = ""
        last_message = ""
        for attempt in range(1, max(1, int(max_attempts)) + 1):
            reload_url = (f"{rel.rstrip('/')}{base}/reload?k={key}"
                          f"&v={os.environ.get('LASR_CAPTCHA_V', '')}"
                          f"&reason=q&c={token}&hl=en")
            status, _headers, body = request("POST", reload_url, data=b"")
            steps.append(f"reload{attempt}:{status}")
            payload = parse_payload(_strip_frame_json(body))
            challenge_id = str(payload.get("challenge_id") or "")
            last_message = str(payload.get("message") or "")
            if challenge_id:
                break
            sleep(1.0)
        if not challenge_id:
            return {"error": "challenge_unavailable", "steps": steps,
                    "message": last_message, "sitekey": key}

        payload_url = (f"{rel.rstrip('/')}{base}/payload?c={challenge_id}"
                       f"&k={key}&v={os.environ.get('LASR_CAPTCHA_V', '')}")
        status, _headers, audio = request("GET", payload_url)
        steps.append(f"payload:{status}:{len(audio)}b")
        if status != 200 or not audio:
            return {"error": "payload_unavailable", "status": status,
                    "steps": steps, "sitekey": key}

        wav = convert_audio(audio)
        engine = stt or load_stt()
        transcript = str(engine(wav) or "").strip()
        if not transcript:
            return {"error": "stt_empty_transcript", "steps": steps,
                    "sitekey": key}

        # The challenge answer is a digit string; a speech model returns words.
        # Keep the raw transcript only when no digit could be recovered, so a
        # non-numeric challenge still gets a chance instead of an empty submit.
        from .captcha import normalize_digits
        answer = normalize_digits(transcript) or transcript

        from urllib.parse import urlencode
        verify_url = f"{rel.rstrip('/')}{base}/userverify?k={key}"
        data = urlencode({"c": challenge_id, "response": answer,
                          "v": os.environ.get("LASR_CAPTCHA_V", ""),
                          "hl": "en"}).encode()
        status, _headers, body = request(
            "POST", verify_url, data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"})
        steps.append(f"userverify:{status}")
        result = parse_payload(_strip_frame_json(body))
        if not result.get("result_token"):
            return {"error": "verify_rejected", "status": status,
                    "message": result.get("message", ""), "steps": steps,
                    "sitekey": key, "transcript_len": len(transcript),
                    "answer_len": len(answer)}
        return {
            "token": str(result["result_token"]),
            "sitekey": key,
            "version": "enterprise" if base.endswith("enterprise") else "v2",
            "transcript_length": len(transcript),
            "answer_length": len(answer),
            "steps": steps,
        }
    except CaptchaAudioUnavailable as exc:
        return {"error": "stt_unavailable", "message": str(exc), "steps": steps}
    except CaptchaAudioError as exc:
        return {"error": "challenge_failed", "message": str(exc), "steps": steps}
    except Exception as exc:  # transport errors, malformed JSON, ...
        return {"error": "challenge_failed", "message": f"{type(exc).__name__}: {exc}",
                "steps": steps}


def _strip_frame_json(raw: bytes | str) -> dict[str, Any]:
    text = _strip_frame(raw)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}
