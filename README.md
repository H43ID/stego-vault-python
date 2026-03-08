# 🔐 StegoVault — Python Edition

> LSB image steganography with AES-256-GCM encryption. Built in Python with Streamlit.

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=for-the-badge&logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-1.32+-red?style=for-the-badge&logo=streamlit)
![Cryptography](https://img.shields.io/badge/AES--256--GCM-secured-green?style=for-the-badge)

---

## Features
- 🔒 AES-256-GCM encryption + PBKDF2-SHA256 key derivation (310,000 iterations)
- 🎲 Password-seeded pixel shuffle — defeats steganalysis
- ⏱ Message expiry — self-destruct timestamp in payload
- ⛔ 3-strike lockout per image per session
- 🧹 Auto-wipe after 5 minutes inactivity
- 🔍 Before vs after pixel comparison with statistics
- ↓ Download encoded PNG directly

## Run Locally
```bash
git clone https://github.com/yourusername/stego-vault-python.git
cd stego-vault-python
pip install -r requirements.txt
streamlit run app.py
```

## Deploy on Streamlit Cloud (Free)
1. Push to GitHub
2. Go to [share.streamlit.io](https://share.streamlit.io)
3. New app → select repo → **main file: `app.py`**
4. Deploy → get free public URL

## Structure
```
stego-vault-python/
├── app.py              ← Streamlit UI
├── core/
│   ├── crypto.py       ← AES-256-GCM + PBKDF2
│   ├── steganography.py← LSB encode/decode + pixel diff
│   └── utils.py        ← session state, lockout, auto-wipe
└── requirements.txt
```

## License
MIT
