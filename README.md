# 🔐 StegoVault — Python Edition

> Hide encrypted secret messages inside ordinary images.
> No one knows a message exists unless they have the password.

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=for-the-badge&logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-1.32+-red?style=for-the-badge&logo=streamlit)
![AES-256](https://img.shields.io/badge/AES--256--GCM-secured-green?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-white?style=for-the-badge)

---

## 🚀 Live Demo

👉 [Open StegoVault](https://stego-vault-python-tglpz7li8nsbzbrcehfo8g.streamlit.app/)

---

## Run Locally

## What is StegoVault?

StegoVault combines two techniques to hide messages with zero trace:

- **Steganography** — hides the existence of the message inside an image
- **Encryption** — makes the message unreadable even if someone finds it

The result is an image that looks completely normal but contains a hidden encrypted payload that only the intended recipient can read.

---

## Features

| Feature | Description |
|---|---|
| 🔒 AES-256-GCM | Military-grade encryption before hiding |
| 🔑 PBKDF2-SHA256 | 310,000 iterations key derivation — brute force resistant |
| 🎲 Pixel Shuffle | Password-seeded random pixel order — defeats steganalysis tools |
| ⏱ Expiry Timer | Self-destruct timestamp embedded inside encrypted payload |
| ⛔ 3-Strike Lockout | 3 wrong attempts locks the image permanently this session |
| 🧹 Auto-Wipe | All data cleared from memory after 5 minutes of inactivity |
| 🔍 Pixel Comparison | Before vs after visual analysis with statistics |
| ↓ Download | Download encoded PNG directly from the browser |

---

## How It Works

### Encoding
1. User uploads a carrier image and types a secret message
2. Message + expiry timestamp → encrypted with AES-256-GCM
3. Encrypted bytes → converted to binary bits
4. Bits → written into the LSB (least significant bit) of each pixel channel
5. Pixel write order is shuffled using a password-seeded random number generator
6. Output image looks identical to the original

### Decoding
1. User uploads the encoded image and enters the password
2. Same password-seeded shuffle reconstructs the pixel reading order
3. LSBs extracted → converted back to encrypted bytes
4. Bytes decrypted using AES-256-GCM → original message revealed
5. Expiry checked — if expired, message is rejected

---

## Security Model

```
Password
   │
   ├─→ PBKDF2-SHA256 (310,000 iterations) ──→ AES-256 Key
   │                                               │
   │                                               ↓
   │                                         AES-256-GCM
   │                                         Encrypt payload
   │                                               │
   └─→ FNV-1a Hash ──→ Pixel shuffle seed          │
                              │                    │
                              ↓                    ↓
                        Shuffled pixel      Encrypted bytes
                        write order    ──→  hidden in pixels
```

---

## Tech Stack

- **Python 3.10+**
- **Streamlit** — web UI framework
- **Pillow** — image processing and pixel manipulation
- **cryptography** — AES-256-GCM + PBKDF2-SHA256

---

## Project Structure

```
stego-vault-python/
├── app.py                  ← Streamlit UI and layout
├── core/
│   ├── crypto.py           ← AES-256-GCM encryption + PBKDF2 key derivation
│   ├── steganography.py    ← LSB encode/decode engine + pixel comparison
│   └── utils.py            ← Session state, lockout, auto-wipe, password strength
└── requirements.txt
```

---

## Run Locally

```bash
git clone https://github.com/H43ID/stego-vault-python.git
cd stego-vault-python
pip install -r requirements.txt
streamlit run app.py
```

App opens at `http://localhost:8501`

---

## License

MIT — free to use, modify and distribute with credit.
