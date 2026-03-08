"""
core/steganography.py — LSB steganography engine using Pillow
"""
import struct
import random
import io
from PIL import Image


def _pw_seed(password: str) -> int:
    h = 0x811c9dc5
    for c in password:
        h ^= ord(c)
        h  = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _build_order(width: int, height: int, password: str) -> list:
    idx = []
    for row in range(height):
        for col in range(width):
            idx.append((row, col, 0))
            idx.append((row, col, 1))
            idx.append((row, col, 2))
    rng = random.Random(_pw_seed(password))
    rng.shuffle(idx)
    return idx


def max_bytes(image: Image.Image) -> int:
    w, h = image.size
    return (w * h * 3 // 8) - 48


def _to_bits(data: bytes) -> str:
    return "".join(bin(b)[2:].zfill(8) for b in data)


def _from_bits(bits: str) -> bytes:
    return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))


def encode(image: Image.Image, encrypted: bytes, password: str) -> Image.Image:
    if len(encrypted) > max_bytes(image):
        raise ValueError(
            f"Message too large. Max {max_bytes(image):,} bytes for this image. "
            f"Use a larger image or shorter message."
        )
    header  = struct.pack(">I", len(encrypted))
    payload = _to_bits(header + encrypted)
    img     = image.convert("RGB")
    pixels  = img.load()
    w, h    = img.size
    order   = _build_order(w, h, password)
    for i, bit in enumerate(payload):
        row, col, ch = order[i]
        px = list(pixels[col, row])
        px[ch] = (px[ch] & 0xFE) | int(bit)
        pixels[col, row] = tuple(px)
    return img


def decode(image: Image.Image, password: str) -> bytes:
    img    = image.convert("RGB")
    pixels = img.load()
    w, h   = img.size
    order  = _build_order(w, h, password)

    hbits = "".join(str(pixels[order[i][1], order[i][0]][order[i][2]] & 1) for i in range(32))
    length = struct.unpack(">I", _from_bits(hbits))[0]

    if length == 0 or length > max_bytes(image):
        raise ValueError("No hidden data found, or wrong password.")

    total = (4 + length) * 8
    bits  = "".join(str(pixels[order[i][1], order[i][0]][order[i][2]] & 1) for i in range(total))
    return _from_bits(bits)[4:]


def pixel_diff(original: Image.Image, encoded: Image.Image) -> dict:
    op = original.convert("RGB").load()
    ep = encoded.convert("RGB").load()
    w, h   = original.size
    step   = max(1, (w * h) // 2000)
    mod, total = 0, 0
    coords = [(x, y) for y in range(h) for x in range(w)]
    for x, y in coords[::step]:
        for c in range(3):
            if op[x,y][c] != ep[x,y][c]:
                mod += 1
            total += 1
    return {
        "sampled":   total // 3,
        "modified":  mod,
        "pct":       round(mod / total * 100, 3) if total else 0,
        "max_change": 1,
    }


def to_bytes(image: Image.Image) -> bytes:
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def from_bytes(data: bytes) -> Image.Image:
    return Image.open(io.BytesIO(data))
