"""Shamir Secret Sharing (ambang k-dari-n) pada medan prima 257-bit.

p = 2^256 + 297 adalah prima dan lebih besar daripada setiap nilai integer
rahasia 32-byte. Nilai y setiap share karena itu cukup direpresentasikan dalam
33 byte, mendekati ukuran rahasia 32 byte (share ideal).

Format satu bagian (teks, mudah disalin/dikirim):
    SS2.<id_segel>.<k>.<n>.<x>.<y_heks>.<checksum>
"""
from __future__ import annotations

import secrets

from .hashing import sha3_hex

PRIME = 2**256 + 297  # prima 257-bit; > 2^256 sehingga memuat seluruh DEK 32-byte
SECRET_BYTES = 32
VERSION = "SS2"


class ShareError(Exception):
    pass


def _checksum(body: str) -> str:
    return sha3_hex(body.encode("utf-8"))[:6]


def encode_share(seal_id: str, k: int, n: int, x: int, y: int) -> str:
    body = f"{VERSION}.{seal_id}.{k}.{n}.{x}.{y:x}"
    return f"{body}.{_checksum(body)}"


def decode_share(text: str) -> dict:
    parts = text.strip().split(".")
    if len(parts) != 7 or parts[0] != VERSION:
        raise ShareError("Format bagian kunci tidak dikenali.")
    if _checksum(".".join(parts[:6])) != parts[6]:
        raise ShareError("Checksum salah (kemungkinan salah ketik atau terpotong).")
    try:
        k, n, x = int(parts[2]), int(parts[3]), int(parts[4])
        y = int(parts[5], 16)
    except ValueError as e:
        raise ShareError("Angka pada bagian kunci tidak valid.") from e
    if not (2 <= k <= n <= 255 and 1 <= x <= n and 0 <= y < PRIME):
        raise ShareError("Nilai bagian kunci di luar batas yang sah.")
    return {"seal_id": parts[1], "k": k, "n": n, "x": x, "y": y}


def split(secret: bytes, k: int, n: int, seal_id: str) -> list[str]:
    """Pecah `secret` (32 byte) menjadi n bagian dengan ambang k."""
    if len(secret) != SECRET_BYTES:
        raise ValueError("Rahasia harus 32 byte.")
    if not 2 <= k <= n <= 255:
        raise ValueError("Syarat: 2 <= k <= n <= 255.")
    coeffs = [int.from_bytes(secret, "big")] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = 0
        for c in reversed(coeffs):  # aturan Horner
            y = (y * x + c) % PRIME
        shares.append(encode_share(seal_id, k, n, x, y))
    return shares


def combine(shares: list[dict]) -> bytes:
    """Pulihkan rahasia dari minimal k bagian (hasil decode_share)."""
    if not shares:
        raise ShareError("Tidak ada bagian kunci.")
    k, n, sid = shares[0]["k"], shares[0]["n"], shares[0]["seal_id"]
    if any(s["k"] != k or s["n"] != n or s["seal_id"] != sid for s in shares):
        raise ShareError("Bagian kunci berasal dari segel yang berbeda.")
    xs = [s["x"] for s in shares]
    if len(set(xs)) != len(xs):
        raise ShareError("Terdapat bagian kunci duplikat.")
    if len(shares) < k:
        raise ShareError(f"Dibutuhkan minimal {k} bagian, hanya ada {len(shares)}.")
    use = shares[:k]
    total = 0
    for i, si in enumerate(use):
        num, den = 1, 1
        for j, sj in enumerate(use):
            if i != j:
                num = (num * (-sj["x"])) % PRIME
                den = (den * (si["x"] - sj["x"])) % PRIME
        total = (total + si["y"] * num * pow(den, -1, PRIME)) % PRIME
    if total >= 2 ** (8 * SECRET_BYTES):
        raise ShareError("Kombinasi bagian tidak menghasilkan kunci yang valid.")
    return total.to_bytes(SECRET_BYTES, "big")
