"""
core/utils.py — session state, lockout, auto-wipe, helpers
"""
import re
import hashlib
import streamlit as st
from datetime import datetime, timezone

MAX_ATTEMPTS = 3


def init_state():
    defaults = {
        "failed":       {},
        "last_active":  datetime.now(timezone.utc).timestamp(),
        "enc_result":   None,
        "dec_result":   None,
        "orig_bytes":   None,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def touch():
    st.session_state["last_active"] = datetime.now(timezone.utc).timestamp()


def wipe_countdown(timeout=300) -> str:
    elapsed   = datetime.now(timezone.utc).timestamp() - st.session_state.get("last_active", 0)
    remaining = max(0, timeout - elapsed)
    return f"{int(remaining//60)}:{str(int(remaining%60)).zfill(2)}"


def check_wipe(timeout=300) -> bool:
    elapsed = datetime.now(timezone.utc).timestamp() - st.session_state.get("last_active", 0)
    if elapsed >= timeout:
        st.session_state["failed"]     = {}
        st.session_state["enc_result"] = None
        st.session_state["dec_result"] = None
        st.session_state["orig_bytes"] = None
        st.session_state["last_active"]= datetime.now(timezone.utc).timestamp()
        return True
    return False


def fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()[:16]


def attempts_left(fp: str) -> int:
    return max(0, MAX_ATTEMPTS - st.session_state["failed"].get(fp, 0))


def locked(fp: str) -> bool:
    return attempts_left(fp) == 0


def record_fail(fp: str) -> int:
    st.session_state["failed"][fp] = st.session_state["failed"].get(fp, 0) + 1
    return attempts_left(fp)


def clear_fails(fp: str):
    st.session_state["failed"].pop(fp, None)


def pw_strength(pw: str) -> dict:
    if not pw:
        return {"pct": 0, "label": "—", "color": "#333"}
    score = sum([
        len(pw) >= 8,
        len(pw) >= 14,
        bool(re.search(r"[A-Z]", pw)),
        bool(re.search(r"[a-z]", pw)),
        bool(re.search(r"[0-9]", pw)),
        bool(re.search(r"[^A-Za-z0-9]", pw)),
    ])
    levels = [
        {"pct": 0,   "label": "—",        "color": "#333333"},
        {"pct": 16,  "label": "WEAK",      "color": "#ff2222"},
        {"pct": 33,  "label": "FAIR",      "color": "#ff8800"},
        {"pct": 55,  "label": "GOOD",      "color": "#ffcc00"},
        {"pct": 78,  "label": "STRONG",    "color": "#88ff44"},
        {"pct": 100, "label": "FORTRESS",  "color": "#44ff88"},
    ]
    return levels[min(score, 5)]


def expiry_seconds(preset: str, val: int = 1, unit: str = "minutes"):
    if preset == "none": return None
    table = {"5m":300,"30m":1800,"1h":3600,"6h":21600,"24h":86400,"7d":604800,"30d":2592000}
    if preset in table: return table[preset]
    if preset == "custom":
        return val * {"minutes":60,"hours":3600,"days":86400}[unit]
    return None
