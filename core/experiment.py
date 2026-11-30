"""Eksperimen terukur Kriptografi + Secret Sharing untuk minimal 10 payload.

Payload sintetis dibuat dengan os.urandom agar hasil tidak terpengaruh kompresi.
Metrik entropi/korelasi share dihitung secara empiris atas representasi byte nilai
share 257-bit; hal ini bukan pengganti pembuktian matematis Shamir.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import math
import os
import platform
import sys
import statistics
import time
import tracemalloc
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import db, sharing, signer, vault_crypto
from .hashing import canonical

PAYLOAD_SIZES = [
    ("1 KB", 1 * 1024), ("5 KB", 5 * 1024), ("10 KB", 10 * 1024),
    ("50 KB", 50 * 1024), ("100 KB", 100 * 1024), ("250 KB", 250 * 1024),
    ("500 KB", 500 * 1024), ("1 MB", 1 * 1024 * 1024),
    ("5 MB", 5 * 1024 * 1024), ("10 MB", 10 * 1024 * 1024),
]


def shannon_entropy(values) -> float:
    values = list(values)
    if not values:
        return 0.0
    counts = Counter(values)
    n = len(values)
    return -sum((count / n) * math.log2(count / n) for count in counts.values())


def _pearson(a: list[int], b: list[int]) -> float:
    if len(a) != len(b) or len(a) < 2:
        return 0.0
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    da, db = [x - ma for x in a], [x - mb for x in b]
    den = math.sqrt(sum(x * x for x in da) * sum(y * y for y in db))
    return sum(x * y for x, y in zip(da, db)) / den if den else 0.0


def _share_bytes(text: str) -> bytes:
    d = sharing.decode_share(text)
    return d["y"].to_bytes((sharing.PRIME.bit_length() + 7) // 8, "big")


def analyze_share_statistics(threshold: int, total: int, samples: int = 512) -> dict:
    """Estimasi empiris entropi byte per posisi dan korelasi share independen.

    Setiap sampel memakai secret 32-byte dan koefisien acak baru. Statistik ini
    bersifat diagnostik empiris, tidak membuktikan kerahasiaan sempurna.
    """
    if samples < 32:
        raise ValueError("Minimal 32 sampel statistik independen diperlukan.")
    width = (sharing.PRIME.bit_length() + 7) // 8
    byte_columns = [[[] for _ in range(width)] for _ in range(total)]
    normalized_values = [[] for _ in range(total)]
    for idx in range(samples):
        secret = os.urandom(32)
        shares = sharing.split(secret, threshold, total, f"STAT-{idx:06d}")
        for j, share_text in enumerate(shares):
            value = sharing.decode_share(share_text)["y"]
            normalized_values[j].append(value / sharing.PRIME)
            encoded = value.to_bytes(width, "big")
            for pos, byte in enumerate(encoded):
                byte_columns[j][pos].append(byte)
    entropies = [shannon_entropy(column) for person in byte_columns for column in person]
    pairs = list(itertools.combinations(range(total), 2))
    correlations = [_pearson(normalized_values[i], normalized_values[j]) for i, j in pairs]
    return {
        "Sampel statistik independen": samples,
        "Entropi byte share rata-rata (bit)": round(statistics.fmean(entropies), 5),
        "Korelasi Pearson rata-rata antar-share": round(statistics.fmean(correlations), 6) if correlations else 0.0,
        "Korelasi Pearson maksimum absolut antar-share": round(max(abs(x) for x in correlations), 6) if correlations else 0.0,
        "Jumlah pasangan korelasi statistik": len(correlations),
    }


def mean_squared_error(a: bytes, b: bytes) -> float:
    if len(a) != len(b):
        return float("inf")
    if not a:
        return 0.0
    return sum((x - y) ** 2 for x, y in zip(a, b)) / len(a)


def _single_payload(label: str, payload: bytes, threshold: int = 2, total: int = 3) -> dict:
    batch_id = f"EXP-{uuid.uuid4().hex[:8].upper()}"
    evidence_id = f"{batch_id}-001"
    dek = os.urandom(32)
    tracemalloc.start()

    t0 = time.perf_counter()
    blob, _nonce = vault_crypto.encrypt_bytes(payload, dek, batch_id, evidence_id)
    encryption_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    raw_shares = sharing.split(dek, threshold, total, batch_id)
    split_ms = (time.perf_counter() - t0) * 1000

    algorithm = signer.default_algorithm()
    public_key, private_key = signer.generate_keypair(algorithm)
    t0 = time.perf_counter()
    packages = vault_crypto.create_share_packages_from_shares(
        batch_id, raw_shares, "EXP-OPERATOR", algorithm, private_key, threshold, total
    )
    sign_shares_ms = (time.perf_counter() - t0) * 1000

    # Uji seluruh himpunan kombinasi k-dari-n: setiap kombinasi resmi harus
    # merekonstruksi DEK yang identik, bukan hanya satu pasangan yang dipilih.
    decoded_all = [sharing.decode_share(p["share"]) for p in packages]
    all_combinations = list(itertools.combinations(decoded_all, threshold))
    t0 = time.perf_counter()
    subset_results = [sharing.combine(list(combo)) == dek for combo in all_combinations]
    reconstruction_ms = (time.perf_counter() - t0) * 1000 / max(1, len(subset_results))
    all_subsets_recovered = bool(subset_results) and all(subset_results)
    reconstructed_key = sharing.combine(list(all_combinations[0]))

    insufficient_rejected = False
    try:
        sharing.combine(decoded_all[:threshold - 1])
    except sharing.ShareError:
        insufficient_rejected = True

    # Uji integritas share aktif: ubah nilai y dan pastikan tanda tangan paket
    # tidak lagi cocok dengan payload yang ditandatangani.
    tampered_package = dict(packages[0])
    original_share = sharing.decode_share(tampered_package["share"])
    tampered_package["share"] = sharing.encode_share(
        original_share["seal_id"], original_share["k"], original_share["n"],
        original_share["x"], (original_share["y"] + 1) % sharing.PRIME,
    )
    signed_payload = canonical({k: v for k, v in tampered_package.items() if k != "signature"})
    tampered_share_rejected = not signer.verify(
        algorithm, public_key, signed_payload, bytes.fromhex(packages[0]["signature"])
    )

    t0 = time.perf_counter()
    plaintext = vault_crypto.decrypt_bytes(blob, reconstructed_key, batch_id, evidence_id)
    decryption_ms = (time.perf_counter() - t0) * 1000

    _current, peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    share_texts = [p["share"] for p in packages]
    share_vectors = [_share_bytes(s) for s in share_texts]
    entropies = [shannon_entropy(v) for v in share_vectors]
    pair_indices = list(itertools.combinations(range(total), 2))
    correlations = [_pearson(list(share_vectors[i]), list(share_vectors[j]))
                    for i, j in pair_indices]
    package_sizes = [len(json.dumps(p, sort_keys=True, separators=(",", ":")).encode("utf-8")) for p in packages]
    share_bytes = sum(package_sizes)
    storage_total = len(blob) + share_bytes
    expansion = ((storage_total - len(payload)) / len(payload) * 100) if payload else 0.0
    hash_match = hashlib.sha3_256(payload).digest() == hashlib.sha3_256(plaintext).digest()
    field_share_bytes = (sharing.PRIME.bit_length() + 7) // 8
    share_efficiency = (len(dek) / field_share_bytes * 100.0) if field_share_bytes else 0.0

    return {
        "Payload": label,
        "Payload (B)": len(payload),
        "Konfigurasi (t-of-n)": f"{threshold}-of-{total}",
        "Ambang t": threshold,
        "Jumlah share n": total,
        "Toleransi share hilang (n-t)": total - threshold,
        "Batas share bocor di bawah ambang (t-1)": threshold - 1,
        "Kombinasi t-dari-n diuji": len(all_combinations),
        "Semua kombinasi t-dari-n berhasil": bool(all_subsets_recovered),
        "Share kurang dari t ditolak": bool(insufficient_rejected),
        "Share termodifikasi ditolak tanda tangan": bool(tampered_share_rejected),
        "Ciphertext (B)": len(blob),
        "Ukuran rahasia (B)": len(dek),
        "Ukuran nilai share Shamir (B)": field_share_bytes,
        "Efisiensi ukuran share (%)": round(share_efficiency, 4),
        "Ukuran paket share total (B)": share_bytes,
        "Rata-rata paket share (B)": round(statistics.fmean(package_sizes), 2),
        "Total komunikasi distribusi share (B)": share_bytes,
        "Total tersimpan (B)": storage_total,
        "Ekspansi ukuran (%)": round(expansion, 4),
        "Enkripsi AES-GCM (ms)": round(encryption_ms, 4),
        "Split Shamir (ms)": round(split_ms, 4),
        "Tanda tangan semua share (ms)": round(sign_shares_ms, 4),
        "Rekonstruksi per kombinasi (ms)": round(reconstruction_ms, 4),
        "Dekripsi (ms)": round(decryption_ms, 4),
        "Entropi rata-rata share (bit/byte)": round(statistics.fmean(entropies), 5),
        "Korelasi rata-rata antar-share": round(statistics.fmean(correlations), 5),
        "Jumlah pasangan korelasi dihitung": len(correlations),
        "Korelasi minimum antar-share": round(min(correlations), 5) if correlations else 0.0,
        "Korelasi maksimum antar-share": round(max(correlations), 5) if correlations else 0.0,
        "MSE rekonstruksi": mean_squared_error(payload, plaintext),
        "Hash SHA3 cocok": bool(hash_match),
        "Uji k-1 share ditolak": bool(insufficient_rejected),
        "Peak memori (B)": int(peak_memory),
        "Algoritma tanda tangan share": algorithm,
        "Ambang Shamir": f"{threshold}-of-{total}",
    }


def run_standard_experiment() -> list[dict]:
    """Jalankan sepuluh payload acak: 1 KB sampai 10 MB; seluruh hasil aktual runtime."""
    return [_single_payload(label, os.urandom(size)) for label, size in PAYLOAD_SIZES]


def run_uploaded_experiment(files: list[tuple[str, bytes]]) -> list[dict]:
    if not files:
        raise ValueError("Pilih minimal satu payload.")
    return [_single_payload(name, content) for name, content in files]


def run_parameter_sweep(repeats: int = 3,
                        configurations: list[tuple[int, int]] | None = None) -> list[dict]:
    """Jalankan 10 ukuran payload pada beberapa ambang Shamir, berulang.

    Konfigurasi bawaan (2,3), (3,5), dan (5,7) dipilih dari contoh risiko
    ketersediaan/kerahasiaan pada materi Secret Sharing pertemuan 11.
    """
    if not 1 <= repeats <= 10:
        raise ValueError("Jumlah ulangan harus berada pada rentang 1..10.")
    configurations = configurations or [(2, 3), (3, 5), (5, 7)]
    for threshold, total in configurations:
        if not 2 <= threshold <= total <= 10:
            raise ValueError(f"Konfigurasi {threshold}-of-{total} tidak valid (2 <= t <= n <= 10).")
    rows = []
    for threshold, total in configurations:
        for trial in range(1, repeats + 1):
            statistical_profile = analyze_share_statistics(threshold, total, samples=512)
            for label, size in PAYLOAD_SIZES:
                row = _single_payload(label, os.urandom(size), threshold, total)
                row.update(statistical_profile)
                row["Ulangan"] = trial
                rows.append(row)
    return rows


def summarize_parameter_sweep(rows: list[dict]) -> list[dict]:
    """Ringkas rerata dan simpangan baku metrik numerik per payload/konfigurasi."""
    grouped: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        grouped.setdefault((row["Payload"], row["Konfigurasi (t-of-n)"]), []).append(row)
    metrics = [
        "Enkripsi AES-GCM (ms)", "Split Shamir (ms)", "Tanda tangan semua share (ms)",
        "Rekonstruksi per kombinasi (ms)", "Dekripsi (ms)", "Peak memori (B)",
        "Ekspansi ukuran (%)", "Ukuran paket share total (B)",
        "Total komunikasi distribusi share (B)", "Efisiensi ukuran share (%)",
        "Entropi byte share rata-rata (bit)", "Korelasi Pearson rata-rata antar-share",
    ]
    summaries = []
    for (payload, config), items in grouped.items():
        out = {"Payload": payload, "Konfigurasi (t-of-n)": config,
               "Jumlah ulangan": len(items),
               "Semua kombinasi t-dari-n berhasil (%)": round(100 * sum(bool(x["Semua kombinasi t-dari-n berhasil"]) for x in items) / len(items), 2),
               "Share kurang dari t ditolak (%)": round(100 * sum(bool(x["Share kurang dari t ditolak"]) for x in items) / len(items), 2),
               "Share termodifikasi ditolak (%)": round(100 * sum(bool(x["Share termodifikasi ditolak tanda tangan"]) for x in items) / len(items), 2),
               "Hash cocok (%)": round(100 * sum(bool(x["Hash SHA3 cocok"]) for x in items) / len(items), 2),
               "MSE rata-rata": statistics.fmean(float(x["MSE rekonstruksi"]) for x in items)}
        for metric in metrics:
            if metric not in items[0]:
                continue
            values = [float(x[metric]) for x in items]
            out[f"Rerata {metric}"] = round(statistics.fmean(values), 5)
            out[f"Simpangan baku {metric}"] = round(statistics.stdev(values), 5) if len(values) > 1 else 0.0
        summaries.append(out)
    return summaries


def save_results(rows: list[dict], source: str = "payload_sintetis",
                 summary_rows: list[dict] | None = None) -> dict:
    exp_dir = db.data_dir() / "experiments"
    exp_dir.mkdir(parents=True, exist_ok=True)
    run_id = "EXP-RUN-" + uuid.uuid4().hex[:10].upper()
    payload = {"run_id": run_id, "created_at_utc": datetime.now(timezone.utc).isoformat(),
               "source": source, "method_pair": "Cryptography + Secret Sharing",
               "environment": {"python": sys.version.split()[0], "platform": platform.platform(),
                               "signature_algorithm_default": signer.default_algorithm(),
                               "post_quantum_liboqs_available": bool(signer.pq_available())},
               "measurement_note": "Hasil aktual saat run; ulangi pada perangkat kelompok sebelum digunakan dalam laporan.",
               "rows": rows, "summary": summary_rows or summarize_parameter_sweep(rows)}
    json_path = exp_dir / f"{run_id}.json"
    csv_path = exp_dir / f"{run_id}.csv"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    if rows:
        import csv
        with csv_path.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
    return {"run_id": run_id, "json_path": str(json_path), "csv_path": str(csv_path), "metadata": payload}
