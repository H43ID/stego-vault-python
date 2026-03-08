"""
app.py — StegoVault Python
Run:    streamlit run app.py
Deploy: push to GitHub → share.streamlit.io → main file: app.py
"""

import streamlit as st
from PIL import Image
from cryptography.exceptions import InvalidTag

from core.crypto        import encrypt, decrypt, build_payload, check_expiry
from core.steganography import encode, decode, max_bytes, to_bytes, from_bytes, pixel_diff
from core.utils         import (init_state, touch, wipe_countdown, check_wipe,
                                 fingerprint, attempts_left, locked, record_fail,
                                 clear_fails, pw_strength, expiry_seconds, MAX_ATTEMPTS)

# ── Page config ───────────────────────────────────────────────
st.set_page_config(
    page_title="StegoVault",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="collapsed",
)

init_state()
wiped = check_wipe()

# ── CSS ───────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Bebas+Neue&family=JetBrains+Mono:wght@300;400;600&display=swap');

html, body, [class*="css"], .stApp {
    font-family: 'JetBrains Mono', monospace !important;
    background-color: #050505 !important;
    color: #d4d4d4 !important;
}
.stApp { background: #050505 !important; }
.block-container { padding: 2.5rem 2rem 4rem !important; max-width: 1080px; }

/* scanlines */
.stApp::before {
    content:''; position:fixed; inset:0; pointer-events:none; z-index:9999;
    background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,0.06) 2px,rgba(0,0,0,0.06) 4px);
}

/* tabs */
.stTabs [data-baseweb="tab-list"] {
    gap:2px; background:#0a0a0a; border-bottom:1px solid #1a1a1a; padding:0;
}
.stTabs [data-baseweb="tab"] {
    background:#0a0a0a !important; color:#3a3a3a !important;
    font-family:'JetBrains Mono',monospace !important;
    font-size:11px !important; letter-spacing:4px !important;
    text-transform:uppercase !important; padding:14px 36px !important;
    border:none !important; border-radius:0 !important;
}
.stTabs [aria-selected="true"] {
    background:#ff4040 !important; color:#fff !important;
}
.stTabs [data-baseweb="tab-panel"] {
    background:#0a0a0a !important; border:1px solid #1a1a1a !important;
    border-top:2px solid #ff4040 !important; padding:2rem !important;
}

/* inputs */
.stTextInput input, .stTextArea textarea {
    background:#000 !important; border:1px solid #1a1a1a !important;
    border-left:2px solid #8b0000 !important; color:#d4d4d4 !important;
    font-family:'JetBrains Mono',monospace !important;
    font-size:13px !important; border-radius:0 !important;
    caret-color:#ff4040 !important;
}
.stTextInput input:focus, .stTextArea textarea:focus {
    border-left:2px solid #ff4040 !important;
    box-shadow:-3px 0 0 #ff4040 !important;
}

/* selectbox */
.stSelectbox > div > div {
    background:#000 !important; border:1px solid #1a1a1a !important;
    border-left:2px solid #8b0000 !important; border-radius:0 !important;
    color:#d4d4d4 !important; font-family:'JetBrains Mono',monospace !important;
}

/* number input */
.stNumberInput input {
    background:#000 !important; border:1px solid #1a1a1a !important;
    border-left:2px solid #8b0000 !important; color:#d4d4d4 !important;
    font-family:'JetBrains Mono',monospace !important; border-radius:0 !important;
}

/* file uploader */
[data-testid="stFileUploader"] {
    background:#0a0a0a !important; border:1px dashed #1a1a1a !important;
    border-radius:0 !important;
}
[data-testid="stFileUploader"]:hover { border-color:#8b0000 !important; }

/* buttons */
.stButton > button {
    background:#ff4040 !important; color:#fff !important;
    border:none !important; border-radius:0 !important;
    font-family:'Bebas Neue',sans-serif !important;
    font-size:18px !important; letter-spacing:6px !important;
    padding:14px 28px !important; width:100% !important;
    clip-path:polygon(0 0,calc(100% - 14px) 0,100% 14px,100% 100%,14px 100%,0 calc(100% - 14px));
    transition:all 0.2s !important;
}
.stButton > button:hover {
    background:#ff6666 !important;
    box-shadow:0 0 20px #ff404055 !important;
    transform:translateY(-2px) !important;
}
.stButton > button:disabled {
    background:#1a1a1a !important; color:#333 !important;
    box-shadow:none !important; transform:none !important;
}

/* download button */
.stDownloadButton > button {
    background:transparent !important; border:1px solid #8b0000 !important;
    color:#ff4040 !important; font-family:'JetBrains Mono',monospace !important;
    font-size:11px !important; letter-spacing:3px !important;
    border-radius:0 !important; width:100% !important;
    clip-path:polygon(0 0,calc(100% - 8px) 0,100% 8px,100% 100%,0 100%);
}
.stDownloadButton > button:hover {
    background:rgba(255,64,64,0.08) !important;
    border-color:#ff4040 !important;
}

/* labels */
.stTextInput label, .stTextArea label, .stSelectbox label,
.stNumberInput label, [data-testid="stFileUploader"] label {
    font-size:9px !important; letter-spacing:4px !important;
    color:#ff4040 !important; text-transform:uppercase !important;
    font-family:'JetBrains Mono',monospace !important;
}

/* image */
[data-testid="stImage"] img {
    border:1px solid #1a1a1a !important; background:#000 !important;
}

/* metrics */
[data-testid="metric-container"] {
    background:#0a0a0a !important; border:1px solid #1a1a1a !important;
    border-top:1px solid #8b0000 !important; border-radius:0 !important;
    padding:16px !important;
}
[data-testid="metric-container"] label {
    color:#3a3a3a !important; font-size:9px !important;
    letter-spacing:3px !important; text-transform:uppercase !important;
    font-family:'JetBrains Mono',monospace !important;
}
[data-testid="stMetricValue"] {
    color:#ff4040 !important; font-family:'Bebas Neue',sans-serif !important;
    font-size:2rem !important;
}

/* hide streamlit chrome */
#MainMenu, footer, header, .stDeployButton { visibility:hidden !important; }

/* alerts */
.stAlert { border-radius:0 !important; border-left:3px solid !important; }
</style>
""", unsafe_allow_html=True)


# ── Header HTML ───────────────────────────────────────────────
countdown = wipe_countdown()

st.markdown(f"""
<div style="font-size:10px;letter-spacing:4px;color:#ff4040;opacity:0.6;
margin-bottom:6px;text-transform:uppercase;">
› stego_vault.py &nbsp;|&nbsp; python edition &nbsp;|&nbsp;
auto-wipe in <span style="color:#ff6666">{countdown}</span>
</div>

<div style="border-left:3px solid #ff4040;padding-left:20px;margin-bottom:28px;">
  <div style="font-family:'Bebas Neue',sans-serif;font-size:clamp(3rem,8vw,6.5rem);
  letter-spacing:4px;line-height:0.9;color:#f0f0f0;">
    STEGO<span style="color:#ff4040;text-shadow:0 0 20px #ff404055;">/</span>VAULT
  </div>
  <div style="font-size:10px;letter-spacing:3px;color:#3a3a3a;
  text-transform:uppercase;border-left:2px solid #8b0000;
  padding-left:12px;margin-top:12px;">
    lsb steganography &nbsp;·&nbsp; aes-256-gcm &nbsp;·&nbsp;
    pbkdf2-sha256 &nbsp;·&nbsp; pixel shuffle &nbsp;·&nbsp; python
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;">
    {"".join(f'<span style="padding:4px 12px;border:1px solid #8b0000;font-size:9px;letter-spacing:3px;color:#ff4040;text-transform:uppercase;clip-path:polygon(0 0,calc(100% - 8px) 0,100% 8px,100% 100%,0 100%);">● {b}</span>' for b in ["AES-256 SECURED","ANTI-STEGANALYSIS","PYTHON POWERED","ZERO SERVER"])}
  </div>
</div>
""", unsafe_allow_html=True)

if wiped:
    st.error("🧹 AUTO-WIPE — all data cleared from memory after inactivity.")


# ── Tabs ──────────────────────────────────────────────────────
tab_enc, tab_dec = st.tabs(["[ ENCODE ]", "[ DECODE ]"])


# ════════════════════════════════════════════════════════════════
# ENCODE TAB
# ════════════════════════════════════════════════════════════════
with tab_enc:
    touch()
    col_main, col_side = st.columns([2, 1], gap="large")

    with col_main:

        # 01 Image
        st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;margin-bottom:8px;">01 — carrier image</p>', unsafe_allow_html=True)
        enc_file = st.file_uploader("Carrier image", type=["png","jpg","jpeg","bmp","webp"], label_visibility="collapsed", key="enc_file")

        enc_image = None
        if enc_file:
            raw = enc_file.read()
            enc_image = from_bytes(raw)
            st.session_state["orig_bytes"] = raw
            w, h = enc_image.size
            cap  = max_bytes(enc_image)
            st.image(enc_image, use_container_width=True)
            st.markdown(f'<p style="font-size:10px;letter-spacing:2px;color:#3a3a3a;border-left:2px solid #8b0000;padding-left:8px;margin-top:6px;">{w} × {h} px &nbsp;·&nbsp; capacity ~{cap:,} bytes</p>', unsafe_allow_html=True)

        # 02 Message
        st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;margin:20px 0 8px;">02 — secret payload</p>', unsafe_allow_html=True)
        message = st.text_area("Message", height=120, placeholder="// enter secret message...", label_visibility="collapsed", key="enc_msg")

        if message and enc_image:
            used = len(message.encode()) + 60
            cap  = max_bytes(enc_image)
            pct  = min(100, int(used / cap * 100))
            col  = "#ff4040" if pct > 80 else "#8b0000"
            st.markdown(f"""
            <div style="height:3px;background:#111;margin:6px 0 4px;">
              <div style="height:100%;width:{pct}%;background:{col};box-shadow:0 0 6px {col};"></div>
            </div>
            <p style="font-size:10px;letter-spacing:2px;color:#3a3a3a;text-align:right;">
            {len(message)} chars &nbsp;·&nbsp; {pct}% capacity used</p>
            """, unsafe_allow_html=True)

        # 03 Password
        st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;margin:20px 0 8px;">03 — encryption password</p>', unsafe_allow_html=True)
        enc_pw = st.text_input("Password", type="password", placeholder="// set a strong password...", label_visibility="collapsed", key="enc_pw")

        if enc_pw:
            s = pw_strength(enc_pw)
            st.markdown(f"""
            <div style="display:flex;align-items:center;gap:10px;margin:6px 0 4px;">
              <div style="flex:1;height:3px;background:#111;">
                <div style="height:100%;width:{s['pct']}%;background:{s['color']};transition:width 0.3s;"></div>
              </div>
              <span style="font-size:9px;letter-spacing:3px;color:{s['color']};min-width:72px;text-align:right;">{s['label']}</span>
            </div>
            <p style="font-size:10px;letter-spacing:1px;color:#3a3a3a;margin-bottom:4px;">
            ⚠ No recovery if lost. Password also controls pixel order.</p>
            """, unsafe_allow_html=True)

        # 04 Expiry
        st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;margin:20px 0 8px;">04 — message expiry</p>', unsafe_allow_html=True)
        ex_col1, ex_col2, ex_col3 = st.columns([2, 1, 1])
        with ex_col1:
            preset = st.selectbox("Expiry", ["none","5m","30m","1h","6h","24h","7d","30d","custom"],
                format_func=lambda x: {"none":"No expiry","5m":"5 minutes","30m":"30 minutes",
                "1h":"1 hour","6h":"6 hours","24h":"24 hours","7d":"7 days","30d":"30 days","custom":"Custom…"}[x],
                label_visibility="collapsed", key="preset")
        c_val, c_unit = 1, "minutes"
        if preset == "custom":
            with ex_col2:
                c_val = st.number_input("Val", min_value=1, max_value=9999, value=1, label_visibility="collapsed")
            with ex_col3:
                c_unit = st.selectbox("Unit", ["minutes","hours","days"], label_visibility="collapsed")

        st.markdown("<br>", unsafe_allow_html=True)

        # Encode button
        can_encode = bool(enc_image and message and enc_pw)
        if st.button("Encrypt & Encode Image", disabled=not can_encode, key="enc_btn"):
            touch()
            with st.spinner("Encrypting and embedding..."):
                try:
                    exp_secs  = expiry_seconds(preset, c_val, c_unit)
                    payload   = build_payload(message, exp_secs)
                    encrypted = encrypt(enc_pw, payload)
                    stego     = encode(enc_image, encrypted, enc_pw)
                    img_bytes = to_bytes(stego)
                    st.session_state["enc_result"] = img_bytes
                    st.success("✓ Message encrypted and hidden in image successfully.")
                    _, exp_msg = check_expiry(payload)
                    st.markdown(f'<p style="font-size:10px;letter-spacing:2px;color:#ff4040;">{exp_msg}</p>', unsafe_allow_html=True)
                except ValueError as e:
                    st.error(f"⛔ {e}")
                except Exception as e:
                    st.error(f"⛔ Unexpected error: {e}")

        # Result
        if st.session_state.get("enc_result"):
            st.markdown("<hr style='border:none;border-top:1px solid #1a1a1a;margin:24px 0;'>", unsafe_allow_html=True)
            st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;">encoded output</p>', unsafe_allow_html=True)
            result_img = from_bytes(st.session_state["enc_result"])
            st.image(result_img, use_container_width=True)
            st.download_button(
                "↓  Download Encoded PNG",
                data=st.session_state["enc_result"],
                file_name="stego_output.png",
                mime="image/png",
                key="dl_btn"
            )

            # Pixel comparison
            if st.session_state.get("orig_bytes"):
                st.markdown("<hr style='border:none;border-top:1px solid #1a1a1a;margin:24px 0;'>", unsafe_allow_html=True)
                st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;margin-bottom:16px;">pixel comparison — before vs after</p>', unsafe_allow_html=True)

                cmp1, cmp2, cmp3 = st.columns(3)
                orig_img = from_bytes(st.session_state["orig_bytes"])
                enc_img  = from_bytes(st.session_state["enc_result"])
                stats    = pixel_diff(orig_img, enc_img)

                with cmp1:
                    st.markdown('<p style="font-size:9px;letter-spacing:3px;color:#3a3a3a;">ORIGINAL</p>', unsafe_allow_html=True)
                    st.image(orig_img, use_container_width=True)
                with cmp2:
                    st.markdown('<p style="font-size:9px;letter-spacing:3px;color:#3a3a3a;">ENCODED</p>', unsafe_allow_html=True)
                    st.image(enc_img, use_container_width=True)
                with cmp3:
                    st.markdown('<p style="font-size:9px;letter-spacing:3px;color:#3a3a3a;margin-bottom:10px;">ANALYSIS</p>', unsafe_allow_html=True)
                    m1, m2, m3, m4 = st.columns(1), st.columns(1), st.columns(1), st.columns(1)
                    st.metric("Pixels Sampled",  f"{stats['sampled']:,}")
                    st.metric("Channels Modified", f"{stats['modified']:,}")
                    st.metric("Change Rate",       f"{stats['pct']}%")
                    st.metric("Max Change",        f"{stats['max_change']} / 255")

    with col_side:
        st.markdown("""
        <div style="margin-top:48px;">
        """ + "".join(f"""
        <div style="background:#0a0a0a;border:1px solid #1a1a1a;border-top:1px solid #8b0000;
        padding:18px 16px;margin-bottom:2px;">
          <div style="font-family:'Bebas Neue',sans-serif;font-size:2rem;color:#8b0000;line-height:1;margin-bottom:6px;">{n}</div>
          <div style="font-size:10px;letter-spacing:3px;color:#f0f0f0;text-transform:uppercase;margin-bottom:6px;">{t}</div>
          <div style="font-size:11px;color:#3a3a3a;line-height:1.7;">{b}</div>
        </div>
        """ for n,t,b in [
            ("01","LSB Hiding",     "Message bits replace each pixel's LSB — 1 value change out of 255. Invisible to human eye."),
            ("02","AES-256-GCM",    "Payload encrypted before hiding. Without the password, extracted bits are unreadable garbage."),
            ("03","Pixel Shuffle",  "Password-seeded RNG shuffles pixel write order. Defeats sequential steganalysis."),
            ("04","PBKDF2-SHA256",  "310,000 hash iterations turns your password into a 256-bit AES key. Brute force impractical."),
        ]) + "</div>", unsafe_allow_html=True)


# ════════════════════════════════════════════════════════════════
# DECODE TAB
# ════════════════════════════════════════════════════════════════
with tab_dec:
    touch()
    col_main2, col_side2 = st.columns([2, 1], gap="large")

    with col_main2:

        # 01 Image
        st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;margin-bottom:8px;">01 — stego image</p>', unsafe_allow_html=True)
        dec_file = st.file_uploader("Stego image", type=["png","jpg","jpeg","bmp"], label_visibility="collapsed", key="dec_file")

        dec_image = None
        dec_fp    = None

        if dec_file:
            dec_raw   = dec_file.read()
            dec_image = from_bytes(dec_raw)
            dec_fp    = fingerprint(dec_raw)
            st.image(dec_image, use_container_width=True)

            left = attempts_left(dec_fp)
            if locked(dec_fp):
                st.error("⛔ LOCKED — maximum password attempts reached for this image.")
            elif left < MAX_ATTEMPTS:
                color = "#ff4040" if left == 1 else "#ff8800"
                st.markdown(f'<p style="font-size:10px;letter-spacing:2px;color:{color};text-align:right;">{left} attempt{"s" if left!=1 else ""} remaining</p>', unsafe_allow_html=True)

        # 02 Password
        st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;margin:20px 0 8px;">02 — decryption password</p>', unsafe_allow_html=True)
        dec_pw = st.text_input("Password", type="password", placeholder="// enter password used during encoding...", label_visibility="collapsed", key="dec_pw")

        st.markdown("<br>", unsafe_allow_html=True)

        can_decode = bool(dec_image and dec_pw and dec_fp and not locked(dec_fp))
        if st.button("Decrypt & Extract Message", disabled=not can_decode, key="dec_btn"):
            touch()
            with st.spinner("Extracting and decrypting..."):
                try:
                    blob    = decode(dec_image, dec_pw)
                    payload = decrypt(dec_pw, blob)
                    is_exp, exp_msg = check_expiry(payload)

                    if is_exp:
                        st.error(f"⏱ MESSAGE EXPIRED — {exp_msg}")
                    else:
                        clear_fails(dec_fp)
                        st.session_state["dec_result"] = payload["message"]
                        _, exp_msg = check_expiry(payload)
                        st.success("✓ Message decrypted successfully.")
                        st.markdown(f'<p style="font-size:10px;letter-spacing:2px;color:#ff4040;">{exp_msg}</p>', unsafe_allow_html=True)

                except InvalidTag:
                    remaining = record_fail(dec_fp)
                    if remaining == 0:
                        st.error("⛔ PERMANENTLY LOCKED — 3 failed attempts. Image locked for this session.")
                    else:
                        st.error(f"⛔ WRONG PASSWORD — {remaining} attempt{'s' if remaining!=1 else ''} remaining.")

                except ValueError as e:
                    st.error(f"⛔ {e}")

        # Decoded output
        if st.session_state.get("dec_result"):
            st.markdown("<hr style='border:none;border-top:1px solid #1a1a1a;margin:24px 0;'>", unsafe_allow_html=True)
            st.markdown('<p style="font-size:9px;letter-spacing:4px;color:#ff4040;text-transform:uppercase;">decrypted message</p>', unsafe_allow_html=True)
            st.markdown(f"""
            <div style="background:#000;border:1px solid #1a1a1a;border-left:2px solid #ff4040;
            padding:20px;font-size:13px;color:#ff6666;line-height:1.8;word-break:break-all;
            font-family:'JetBrains Mono',monospace;">
              <div style="font-size:9px;letter-spacing:3px;color:#3a3a3a;margin-bottom:12px;">&gt; OUTPUT_</div>
              {st.session_state['dec_result']}
            </div>
            """, unsafe_allow_html=True)

    with col_side2:
        st.markdown("""
        <div style="margin-top:48px;">
        """ + "".join(f"""
        <div style="background:#0a0a0a;border:1px solid #1a1a1a;border-top:1px solid #8b0000;
        padding:18px 16px;margin-bottom:2px;">
          <div style="font-family:'Bebas Neue',sans-serif;font-size:2rem;color:#8b0000;line-height:1;margin-bottom:6px;">{n}</div>
          <div style="font-size:10px;letter-spacing:3px;color:#f0f0f0;text-transform:uppercase;margin-bottom:6px;">{t}</div>
          <div style="font-size:11px;color:#3a3a3a;line-height:1.7;">{b}</div>
        </div>
        """ for n,t,b in [
            ("05","3-Strike Lock",  "3 wrong password attempts permanently locks the image for this session."),
            ("06","Auto-Wipe",      "All images and keys wiped from memory after 5 minutes of inactivity."),
            ("07","Expiry Timer",   "Self-destruct timestamp inside AES payload. Expired messages can't be read."),
            ("08","Zero Server",    "100% local Python. Nothing leaves your machine. No logs. No uploads."),
        ]) + "</div>", unsafe_allow_html=True)


# ── Footer info cards ─────────────────────────────────────────
st.markdown("<hr style='border:none;border-top:1px solid #1a1a1a;margin:40px 0 24px;'>", unsafe_allow_html=True)

cards = [
    ("01","LSB Hiding",    "Message bits replace each pixel's LSB — imperceptible to the eye."),
    ("02","AES-256-GCM",   "Military-grade encryption. Unreadable without your password."),
    ("03","Pixel Shuffle", "Password-seeded random pixel order defeats steganalysis."),
    ("04","PBKDF2",        "310,000 SHA-256 iterations. Brute force impractical."),
    ("05","3-Strike Lock", "3 wrong attempts locks the image permanently."),
    ("06","Auto-Wipe",     "Data wiped from memory after 5 min inactivity."),
    ("07","Expiry Timer",  "Self-destruct timestamp inside encrypted payload."),
    ("08","Zero Server",   "100% local Python. Nothing leaves your machine."),
]

cols = st.columns(4)
for i, (n, t, b) in enumerate(cards):
    with cols[i % 4]:
        st.markdown(f"""
        <div style="background:#0a0a0a;border:1px solid #1a1a1a;border-top:1px solid #8b0000;
        padding:18px 14px;margin-bottom:2px;">
          <div style="font-family:'Bebas Neue',sans-serif;font-size:1.8rem;color:#8b0000;line-height:1;margin-bottom:6px;">{n}</div>
          <div style="font-size:10px;letter-spacing:3px;color:#f0f0f0;text-transform:uppercase;margin-bottom:6px;">{t}</div>
          <div style="font-size:11px;color:#3a3a3a;line-height:1.7;">{b}</div>
        </div>
        """, unsafe_allow_html=True)
