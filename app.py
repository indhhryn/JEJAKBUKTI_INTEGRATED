"""JEJAKBUKTI — Forensic Command Center (Midnight Galaxy UI).

Terintegrasi penuh dengan backend core/ (AES-256-GCM, SHA3-256, ML-DSA-65,
Shamir Secret Sharing GF(2^256+297), Merkle Tree, Hash Chain, dan SQLite).
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

from core import audit, checkpoint, db, demo_attack, experiment, merkle, seal, service, sharing, signer, vault_crypto
from ui_theme import inject_theme, kpi_card, render_header, status_badge

st.set_page_config(
    page_title="JEJAKBUKTI | Forensic Command Center",
    page_icon="🔐",
    layout="wide",
)
db.init()


def _user() -> dict | None:
    return st.session_state.get("user")


def _officer_map() -> dict[str, dict]:
    return {o["id"]: o for o in service.list_officers()}


def _fmt_officer(oid: str) -> str:
    o = _officer_map().get(oid)
    return f"{o['name']} ({oid})" if o else oid


def _short(h: str | None, n: int = 16) -> str:
    return (h[:n] + "…") if h and len(h) > n else (h or "-")


def _require_role(*roles: str) -> bool:
    u = _user()
    if u is None:
        st.info("Silakan masuk terlebih dahulu melalui halaman @01 Masuk ke JEJAKBUKTI.")
        return False
    if u["role"] not in roles:
        st.error(f"Akses ditolak. Halaman/aksi ini hanya untuk peran: {', '.join(roles)}. Peran Anda: {u['role']}.")
        return False
    return True


# ------------------------------------------------------------------ @01 & @02
def page_login():
    officers = service.list_officers()
    pq_ok = signer.pq_available()
    alg_lbl = signer.default_algorithm()
    st.markdown(
        f"""
        <div class="jb-topbar">
            <div style="display:flex;align-items:center;gap:12px;">
                <span style="font-size:1.25rem;font-weight:800;color:#F8FAFC;">🔐 JEJAKBUKTI</span>
                {status_badge("PROTOTIPE MVP AKADEMIK")}
            </div>
            <div style="display:flex;align-items:center;gap:12px;">
                {status_badge("VALID" if pq_ok else "INCOMPLETE")}
                <span class="jb-mono">Layanan Kriptografi: {alg_lbl} {"Siap" if pq_ok else "(Fallback)"}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not officers:
        st.warning("Belum ada administrator terdaftar di basis data.")
        if st.button("Inisialisasi Administrator Pertama →", type="primary"):
            st.session_state["show_bootstrap"] = True
            st.rerun()
        return

    c_left, c_right = st.columns([1.22, 1], gap="large")
    with c_left:
        st.markdown(
            f"""
            <div>{status_badge("SISTEM RANTAI PENGUASAAN BUKTI DIGITAL")}</div>
            <div class="jb-grad-title">Setiap Bukti Punya Jejak.<br>Setiap Perubahan Dapat Diuji.</div>
            <p style="color:#CBD5E1;font-size:0.96rem;line-height:1.55;margin-bottom:18px;">
                Platform verifikasi integritas bukti digital dengan kriptografi pasca-kuantum NIST FIPS 204
                dan audit terverifikasi berbasis Pohon Merkle.
            </p>
            """,
            unsafe_allow_html=True,
        )
        f1, f2 = st.columns(2)
        with f1:
            st.markdown(
                "<div class='jb-feat-card'><div style='font-weight:700;color:#A78BFA;'>🔑 ML-DSA-65</div>"
                "<div style='font-size:0.84rem;color:#CBD5E1;margin-top:4px;'>Tanda tangan pasca-kuantum (NIST FIPS 204).</div></div>",
                unsafe_allow_html=True,
            )
        with f2:
            st.markdown(
                "<div class='jb-feat-card'><div style='font-weight:700;color:#22D3EE;'>🔒 AES-256-GCM</div>"
                "<div style='font-size:0.84rem;color:#CBD5E1;margin-top:4px;'>Enkripsi terotentikasi berkas bukti digital.</div></div>",
                unsafe_allow_html=True,
            )
        f3, f4 = st.columns(2)
        with f3:
            st.markdown(
                "<div class='jb-feat-card' style='margin-top:10px;'><div style='font-weight:700;color:#34D399;'>#️⃣ SHA3-256</div>"
                "<div style='font-size:0.84rem;color:#CBD5E1;margin-top:4px;'>Fingerprint sidik berkas &amp; rantai hash audit.</div></div>",
                unsafe_allow_html=True,
            )
        with f4:
            st.markdown(
                "<div class='jb-feat-card' style='margin-top:10px;'><div style='font-weight:700;color:#60A5FA;'>🌳 Pohon Merkle</div>"
                "<div style='font-size:0.84rem;color:#CBD5E1;margin-top:4px;'>Checkpoint integritas konsolidasi rantai peristiwa.</div></div>",
                unsafe_allow_html=True,
            )

        st.markdown("<div style='margin-top:18px;font-weight:700;color:#F8FAFC;'>👥 Katalog Akun Terdaftar " + status_badge("DATA DEMO") + "</div>", unsafe_allow_html=True)
        st.caption("Akun di bawah ini dibaca langsung dari SQLite lokal; kunci privat terenkripsi Fernet + scrypt.")
        cols_acc = st.columns(2)
        for idx_o, o in enumerate(officers[:4]):
            with cols_acc[idx_o % 2]:
                st.markdown(
                    f"<div class='jb-card' style='padding:10px 14px;margin-top:6px;'>"
                    f"<div style='display:flex;justify-content:space-between;align-items:center;'>"
                    f"<span style='font-weight:700;color:#F8FAFC;'>{o['name']}</span>{status_badge(o['role'])}"
                    f"</div>"
                    f"<div class='jb-mono' style='font-size:0.74rem;margin-top:4px;'>ID: {o['id']} · {o['algorithm']}</div>"
                    f"</div>",
                    unsafe_allow_html=True,
                )

    with c_right:
        st.markdown(
            "<div class='jb-card' style='border-top:3px solid #8B5CF6;padding:18px 20px;margin-bottom:10px;'>"
            "<div style='font-size:1.15rem;font-weight:700;color:#F8FAFC;'>🛡️ Autentikasi Terproteksi</div>"
            "<div style='font-size:0.84rem;color:#94A3B8;margin-top:2px;'>Pilih jalur autentikasi produksi lokal atau demonstrasi.</div>"
            "</div>",
            unsafe_allow_html=True,
        )
        auth_mode = st.radio("Jalur Masuk", ["Masuk Normal", "Mode Demonstrasi"], horizontal=True, label_visibility="collapsed")
        if auth_mode == "Mode Demonstrasi":
            st.info("Mode Demonstrasi menggunakan akun terdaftar di database lokal dan tetap memverifikasi kata sandi serta keystore Fernet + scrypt.")
        with st.form("login_form"):
            sel = st.selectbox(
                "Nama Pengguna / Akun",
                [o["id"] for o in officers],
                format_func=lambda i: f"{_officer_map()[i]['name']} ({_officer_map()[i]['role']} · {i})",
            )
            pw = st.text_input("Kata Sandi", type="password")
            st.caption("🔐 Kunci privat ML-DSA disimpan terenkripsi dan dibuka di RAM sesi setelah kata sandi terverifikasi.")
            btn_label = "Masuk Mode Demonstrasi" if auth_mode == "Mode Demonstrasi" else "Masuk ke Sistem"
            submitted = st.form_submit_button(btn_label, type="primary", use_container_width=True)
            if submitted:
                try:
                    st.session_state["user"] = service.login(sel, pw)
                    st.session_state["demo_mode"] = (auth_mode == "Mode Demonstrasi")
                    st.rerun()
                except service.AuthError as exc:
                    st.error(f"Autentikasi Ditolak: {exc}")


def page_bootstrap_admin():
    render_header("@02 Inisialisasi Administrator Pertama", "Konfigurasi akun ADMIN perdana ketika basis data masih kosong.")
    if service.list_officers():
        st.info("Administrator sudah terdaftar. Inisialisasi ulang dinonaktifkan demi keamanan.")
        return
    with st.form("bootstrap_admin_form"):
        name = st.text_input("Nama Administrator", placeholder="admin_utama")
        pw = st.text_input("Kata Sandi (min. 8 karakter)", type="password")
        pw2 = st.text_input("Konfirmasi Kata Sandi", type="password")
        if st.form_submit_button("Buat Administrator Pertama", type="primary"):
            if len(pw) < 8 or pw != pw2:
                st.error("Kata sandi harus minimal 8 karakter dan cocok dengan konfirmasi.")
            else:
                try:
                    oid = service.register_officer(name, "ADMIN", pw)
                    st.success(f"Administrator berhasil dibuat dengan ID `{oid}`. Silakan masuk melalui @01 Masuk ke JEJAKBUKTI.")
                except Exception as exc:
                    st.error(str(exc))


# ------------------------------------------------------------------ @03 Dashboards (3 variasi)
def page_dashboard_admin():
    render_header("@03 Ringkasan Administrator", "Pusat kendali administratif, integritas rantai custody, dan status kriptografi.", "ADMIN")
    s = service.stats()
    chain = audit.verify_chain()
    cps = checkpoint.list_all()
    c1, c2, c3, c4 = st.columns(4)
    with c1: kpi_card("Total Petugas", s["officers"], "Terdaftar di SQLite")
    with c2: kpi_card("Batch Bukti", s["batches"], "Terenkripsi AES-256-GCM")
    with c3: kpi_card("Berkas Vault", s["evidence"], "Shamir 2-of-3")
    with c4: kpi_card("Hash Chain", "VALID" if chain["ok"] else "INVALID", f"{chain['count']} event custody")

    batches = service.list_batches()
    if not batches:
        st.info("Basis data belum memiliki batch bukti. Unggah bukti melalui @04 Daftarkan Bukti.")
        return
    df = pd.DataFrame([{
        "Batch ID": b["id"], "Kasus": b["case_id"], "Pengunggah": _fmt_officer(b["officer_id"]),
        "Algoritma": b["algorithm"], "Merkle Root": _short(b["merkle_root"], 20), "Waktu": b["created_at"],
    } for b in batches])
    st.dataframe(df, use_container_width=True, hide_index=True)
    st.caption(f"Checkpoint tersimpan: {len(cps)} · Algoritma default aktif: {signer.default_algorithm()}")


def page_dashboard_petugas():
    u = _user()
    render_header("@03 Ringkasan Petugas / Custodian", "Ruang kerja petugas bukti digital, penguasaan aktif, dan serah-terima masuk.", "PETUGAS")
    evs = service.list_evidence()
    held = [e for e in evs if service.current_holder(e["id"]) == (u["id"] if u else "")]
    incoming = [r for r in service.list_handover_requests() if r["status"] == "PENDING" and r["to_officer"] == (u["id"] if u else "")]
    c1, c2, c3 = st.columns(3)
    with c1: kpi_card("Total Bukti Sistem", len(evs), "Terdaftar di Vault")
    with c2: kpi_card("Dalam Penguasaan Saya", len(held), "Custody Aktif")
    with c3: kpi_card("Serah Terima Masuk", len(incoming), "Menunggu Konfirmasi")
    if not evs:
        st.info("Belum ada barang bukti terdaftar. Gunakan @04 Daftarkan Bukti untuk memulai.")
        return
    rows = [{
        "Evidence ID": e["id"], "Batch": e["batch_id"], "Nama Berkas": e["filename"],
        "Ukuran (B)": e["size"], "SHA3-256": _short(e["sha3"], 20),
        "Pemegang Aktif": _fmt_officer(service.current_holder(e["id"]) or "-"),
    } for e in evs]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def page_dashboard_auditor():
    render_header("@03 Ringkasan Auditor", "Ruang kerja audit integritas bukti digital (read-only).", "AUDITOR")
    chain = audit.verify_chain()
    cps = checkpoint.list_all()
    batches = service.list_batches()
    c1, c2, c3, c4 = st.columns(4)
    with c1: kpi_card("Batch Terdaftar", len(batches), "Siap Diaudit")
    with c2: kpi_card("Event Custody", chain["count"], "Hash Chain")
    with c3: kpi_card("Status Hash Chain", "VALID" if chain["ok"] else "INVALID", "Verifikasi Rantai")
    with c4: kpi_card("Checkpoint Audit", len(cps), "Merkle Registry")
    if not batches:
        st.info("Belum ada batch untuk diaudit.")
        return
    st.markdown(f"Status Rantai Log Global: {status_badge('VALID' if chain['ok'] else 'INVALID')}", unsafe_allow_html=True)
    df = pd.DataFrame([{
        "Batch ID": b["id"], "Kasus": b["case_id"], "Algoritma": b["algorithm"],
        "Merkle Root": _short(b["merkle_root"], 24), "Dibuat": b["created_at"],
    } for b in batches])
    st.dataframe(df, use_container_width=True, hide_index=True)


# ------------------------------------------------------------------ @04 Daftarkan Bukti
def page_register_evidence():
    render_header("@04 Daftarkan Bukti", "Registrasi batch, hashing SHA3-256, enkripsi AES-256-GCM, Shamir 2-of-3, dan tanda tangan ML-DSA-65.")
    if not _require_role("ADMIN", "PETUGAS"):
        return
    with st.form("register_evidence_form"):
        case_id = st.text_input("ID Kasus / Perkara", placeholder="KASUS-2026-001")
        desc = st.text_area("Deskripsi Singkat", height=70)
        uploads = st.file_uploader("Pilih Berkas Bukti Digital", accept_multiple_files=True)
        submit = st.form_submit_button("Enkripsi & Daftarkan Batch", type="primary")
    if submit:
        if not uploads:
            st.error("Pilih minimal satu berkas bukti.")
            return
        files = [(f.name, f.getvalue()) for f in uploads]
        try:
            res = service.register_batch(_user(), files, case_id, desc)
            st.success(f"Batch `{res['batch_id']}` berhasil didaftarkan dan dienkripsi ({res['encryption']}, {res['secret_sharing']}, {res['algorithm']}).")
            st.markdown(f"**Merkle Root:** <span class='jb-mono'>{res['merkle_root']}</span>", unsafe_allow_html=True)
            st.dataframe(pd.DataFrame([{
                "Indeks Share": p["share_index"], "Kustodian": f"custodian_{p['share_index']}",
                "Algoritma": p["algorithm"], "ID Paket": p["package_id"],
            } for p in res["share_packages"]]), use_container_width=True, hide_index=True)
        except Exception as exc:
            st.error(f"Registrasi gagal: {exc}")


# ------------------------------------------------------------------ @05 Serah Terima & Custody
def page_handover():
    render_header("@05 Serah Terima & Custody", "Pencatatan perpindahan penguasaan dan pemeriksaan forensik dengan hash chain bertanda tangan.")
    if not _require_role("ADMIN", "PETUGAS"):
        return
    evs = service.list_evidence()
    if not evs:
        st.info("Belum ada barang bukti.")
        return
    u = _user()
    officers = [o for o in service.list_officers() if o["id"] != u["id"] and o["role"] in ("ADMIN", "PETUGAS")]
    ev_sel = st.selectbox("Pilih Barang Bukti", [e["id"] for e in evs], format_func=lambda i: f"{i} · {next(x['filename'] for x in evs if x['id']==i)}")
    holder = service.current_holder(ev_sel)
    st.info(f"Pemegang aktif saat ini: **{_fmt_officer(holder or '-')}**")
    action = st.selectbox("Jenis Tindakan", list(service.ACTIONS))
    to_off = None
    if action == "SERAH_TERIMA":
        if not officers:
            st.warning("Tidak ada akun ADMIN/PETUGAS lain untuk tujuan serah-terima.")
        else:
            to_off = st.selectbox("Petugas Penerima", [o["id"] for o in officers], format_func=_fmt_officer)
    note = st.text_input("Catatan Tindakan")
    if st.button("Catat & Tandatangani Peristiwa", type="primary"):
        try:
            if action == "SERAH_TERIMA":
                ev_res = service.initiate_handover(u, ev_sel, to_off, note)
                st.success(f"Permintaan serah-terima `{ev_res['request_id']}` dibuat (status `PENDING`, seq #{ev_res['seq']}).")
            else:
                ev_res = service.handover(u, ev_sel, action, to_off, note)
                st.success(f"Peristiwa `{action}` tercatat (seq #{ev_res['seq']}, hash `{_short(ev_res['entry_hash'], 16)}`).")
        except Exception as exc:
            st.error(str(exc))

    st.divider()
    st.subheader("Permintaan Serah-Terima Dua Tahap (PENDING / ACCEPTED / REJECTED)")
    reqs = service.list_handover_requests()
    pending_for_me = [r for r in reqs if r["status"] == "PENDING" and r["to_officer"] == u["id"]]
    if pending_for_me:
        for req in pending_for_me:
            st.markdown(
                f"**{req['id']}** · Bukti `{req['evidence_id']}` · Dari **{_fmt_officer(req['from_officer'])}** · "
                f"Diajukan `{req['created_at']}` · {status_badge('INCOMPLETE')}",
                unsafe_allow_html=True,
            )
            rej_reason = st.text_input("Alasan Penolakan (wajib jika menolak)", key=f"rej_{req['id']}")
            b1, b2 = st.columns(2)
            if b1.button("TERIMA", key=f"acc_{req['id']}", type="primary"):
                try:
                    service.accept_handover(u, req["id"], "Diterima melalui UI")
                    st.success(f"Permintaan `{req['id']}` ACCEPTED.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
            if b2.button("TOLAK", key=f"dec_{req['id']}"):
                try:
                    service.reject_handover(u, req["id"], rej_reason)
                    st.warning(f"Permintaan `{req['id']}` REJECTED.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
    if reqs:
        st.dataframe(pd.DataFrame([{
            "ID": r["id"], "Bukti": r["evidence_id"], "Pengirim": _fmt_officer(r["from_officer"]),
            "Penerima": _fmt_officer(r["to_officer"]), "Status": r["status"],
            "Keputusan/Alasan": r["decision_note"] or "-", "Waktu": r["created_at"],
        } for r in reqs]), use_container_width=True, hide_index=True)


# ------------------------------------------------------------------ @06 Riwayat & Verifikasi
def page_verify():
    render_header("@06 Riwayat & Verifikasi", "Pemeriksaan integritas berkas, tanda tangan digital, hash chain, dan Merkle proof.")
    batches = service.list_batches()
    if not batches:
        st.info("Belum ada batch bukti.")
        return
    bid = st.selectbox("Pilih Batch untuk Diverifikasi", [b["id"] for b in batches])
    if f"ver_{bid}" not in st.session_state:
        st.markdown(f"Status Pemeriksaan: {status_badge('NOT CHECKED')}", unsafe_allow_html=True)
    if st.button("Jalankan Verifikasi Lengkap", type="primary"):
        st.session_state[f"ver_{bid}"] = audit.verify_batch(bid)
    rep = st.session_state.get(f"ver_{bid}")
    if rep:
        badge_lbl = "VALID" if rep["passed"] else ("INCOMPLETE" if any(f["status"] == "HILANG" for f in rep["files"]) else "INVALID")
        st.markdown(f"Hasil Audit Batch: {status_badge(badge_lbl)}", unsafe_allow_html=True)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Tanda Tangan Batch", "VALID" if rep["signature_ok"] else "INVALID")
        c2.metric("Integritas Ciphertext", "VALID" if rep["cipher_integrity_ok"] else "INVALID")
        c3.metric("Rekonstruksi Kunci Vault", "VALID" if rep["key_recovery_ok"] else "INVALID")
        c4.metric("Merkle Root Cocok", "VALID" if rep["actual_root"] == rep["stored_root"] else "INVALID")
        st.dataframe(pd.DataFrame(rep["files"]), use_container_width=True, hide_index=True)
        st.download_button("Ekspor Laporan Audit (JSON)", json.dumps(rep, indent=2), file_name=f"audit_{bid}.json", mime="application/json")

    st.divider()
    st.subheader("Riwayat & Hash Chain Custody")
    chain = audit.verify_chain()
    st.markdown(f"Status Hash Chain: {status_badge('VALID' if chain['ok'] else 'INVALID')} ({chain['count']} entri)", unsafe_allow_html=True)
    with db.connect() as c:
        logs = [dict(r) for r in c.execute("SELECT seq, evidence_id, action, from_officer, to_officer, ts, algorithm, entry_hash FROM custody_log ORDER BY seq DESC").fetchall()]
    if logs:
        st.dataframe(pd.DataFrame(logs), use_container_width=True, hide_index=True)


# ------------------------------------------------------------------ @07 Checkpoint Merkle
def page_merkle_checkpoint():
    render_header("@07 Checkpoint Merkle", "Eksplorasi Pohon Merkle, pembuatan checkpoint audit, dan verifikasi eksternal.")
    batches = service.list_batches()
    if batches:
        bid = st.selectbox("Pilih Batch", [b["id"] for b in batches])
        b = service.get_batch(bid)
        leaves = [m["sha3"] for m in b["manifest"]]
        levels = merkle.build_levels(leaves)
        st.markdown(f"**Merkle Root:** <span class='jb-mono'>{levels[-1][0]}</span>", unsafe_allow_html=True)
        idx = st.number_input("Indeks Berkas untuk Merkle Proof", min_value=0, max_value=max(0, len(leaves) - 1), value=0, step=1)
        proof = merkle.get_proof(levels, int(idx))
        ok_p = merkle.verify_proof(leaves[int(idx)], proof, levels[-1][0])
        st.markdown(f"Verifikasi Merkle Proof: {status_badge('VALID' if ok_p else 'INVALID')}", unsafe_allow_html=True)
        st.graphviz_chart(merkle.to_dot(levels, [m["name"] for m in b["manifest"]], highlight=int(idx)))

    st.divider()
    st.subheader("Checkpoint Audit Eksternal")
    u = _user()
    if u and u["role"] in ("ADMIN", "PETUGAS"):
        if st.button("Buat Checkpoint Audit Baru", type="primary"):
            try:
                cp = checkpoint.create(u)
                st.success(f"Checkpoint `{cp['checkpoint_id']}` dibuat ({cp['algorithm']}).")
            except Exception as exc:
                st.error(str(exc))
    cps = checkpoint.list_all()
    if cps:
        st.dataframe(pd.DataFrame(cps), use_container_width=True, hide_index=True)
        with st.expander("Verifikasi Eksternal Paket Checkpoint"):
            cp_json = st.text_area("Tempel JSON Paket Checkpoint", height=100)
            fp_in = st.text_input("Trusted Signer Fingerprint (opsional)")
            if st.button("Verifikasi Paket Eksternal"):
                try:
                    pkg = json.loads(cp_json)
                    res_cp = checkpoint.verify_package(pkg, trusted_fingerprint=fp_in.strip() or None)
                    st.markdown(f"Status: {status_badge('VALID' if res_cp['passed'] else 'INVALID')}", unsafe_allow_html=True)
                    st.json(res_cp)
                except Exception as exc:
                    st.error(f"Gagal memverifikasi paket: {exc}")


# ------------------------------------------------------------------ @08 Uji Manipulasi (Lab Terisolasi)
def page_tamper_lab():
    render_header("@08 Uji Manipulasi (Lab)", "Laboratorium simulasi tampering TERISOLASI pada salinan uji; tidak menyentuh data produksi.")
    if not _require_role("ADMIN"):
        return
    st.info("Seluruh skenario pada halaman ini dijalankan pada direktori temporer terisolasi (`tempfile`), bukan pada database atau vault produksi.")
    if "lab_results" not in st.session_state:
        st.markdown(f"Status Lab: {status_badge('BELUM DIJALANKAN')}", unsafe_allow_html=True)
    if st.button("Jalankan 3 Skenario Tampering Terisolasi", type="primary"):
        tmp = tempfile.mkdtemp(prefix="jb_lab_")
        prev = os.environ.get("CAPSTONE_DATA")
        os.environ["CAPSTONE_DATA"] = tmp
        try:
            db.init()
            adm_id = service.register_officer("lab_admin", "ADMIN", "LabPass123!")
            adm = service.login(adm_id, "LabPass123!")
            res = service.register_batch(adm, [("lab_sample.txt", b"BASELINE-EVIDENCE-DATA")], "LAB-001", "Lab test")
            bid = res["batch_id"]
            before_ok = audit.verify_batch(bid)["passed"]
            # Skenario A: Flip 1 byte
            demo_attack.flip_byte(bid, 0)
            after_a = audit.verify_batch(bid)["passed"]
            demo_attack.restore_all()
            # Skenario B: Hapus file
            demo_attack.delete_file(bid, 0)
            after_b = audit.verify_batch(bid)["passed"]
            demo_attack.restore_all()
            # Skenario C: Ubah log
            with db.connect() as c:
                c.execute("UPDATE custody_log SET note='tampered' WHERE seq=1")
            after_c = audit.verify_chain()["ok"]
            st.session_state["lab_results"] = [
                {"Skenario": "A. Ubah 1 Byte Vault", "Before": "VALID" if before_ok else "INVALID", "After": "INVALID (Terdeteksi)" if not after_a else "LOLOS"},
                {"Skenario": "B. Hapus File Vault", "Before": "VALID" if before_ok else "INVALID", "After": "INVALID (Terdeteksi)" if not after_b else "LOLOS"},
                {"Skenario": "C. Ubah Event Custody Log", "Before": "VALID", "After": "INVALID (Terdeteksi)" if not after_c else "LOLOS"},
            ]
        finally:
            if prev is None:
                os.environ.pop("CAPSTONE_DATA", None)
            else:
                os.environ["CAPSTONE_DATA"] = prev
            shutil.rmtree(tmp, ignore_errors=True)
    if "lab_results" in st.session_state:
        st.dataframe(pd.DataFrame(st.session_state["lab_results"]), use_container_width=True, hide_index=True)


# ------------------------------------------------------------------ @09 Manajemen Pengguna & Kunci
def page_users_keys():
    render_header("@09 Manajemen Pengguna & Kunci", "Administrasi akun, registry kunci publik, dan metadata Shamir Secret Sharing.")
    if not _require_role("ADMIN"):
        return
    with st.expander("Daftarkan Pengguna Baru", expanded=False):
        with st.form("add_user_form"):
            uname = st.text_input("Username / Nama")
            urole = st.selectbox("Peran", ["PETUGAS", "AUDITOR", "ADMIN"])
            upw = st.text_input("Kata Sandi", type="password")
            if st.form_submit_button("Buat Akun & Keypair"):
                try:
                    oid = service.register_officer(uname, urole, upw)
                    st.success(f"Akun `{uname}` ({urole}) dibuat dengan ID `{oid}`.")
                except Exception as exc:
                    st.error(str(exc))

    officers = service.list_officers()
    st.subheader("Direktori Pengguna & Registry Kunci Publik")
    st.dataframe(pd.DataFrame([{
        "ID": o["id"], "Nama": o["name"], "Peran": o["role"],
        "Algoritma": o["algorithm"], "Public Key (Prefix)": _short(o["public_key"], 24), "Dibuat": o["created_at"],
    } for o in officers]), use_container_width=True, hide_index=True)

    st.subheader("Status Distribusi Share Vault (Metadata Aman)")
    batches = service.list_batches()
    if batches:
        bid = st.selectbox("Pilih Batch untuk Cek Share Vault", [b["id"] for b in batches])
        st.dataframe(pd.DataFrame(vault_crypto.get_share_status(bid)), use_container_width=True, hide_index=True)


# ------------------------------------------------------------------ @10 Panduan & SOP
def page_sop():
    render_header("@10 Panduan & SOP", "Ringkasan arsitektur kriptografi, Shamir Secret Sharing, dan batasan prototipe.")
    st.markdown(
        """
        - **Metode 1 — Kriptografi:** `AES-256-GCM` (enkripsi vault + AAD), `SHA3-256` (fingerprint berkas, Merkle Tree, dan Hash Chain), serta tanda tangan digital **`ML-DSA-65`** (NIST FIPS 204 via `liboqs`, dengan fallback klasik `ECDSA-P256`).
        - **Metode 2 — Secret Sharing:** `Shamir Secret Sharing` di atas medan prima 257-bit $p = 2^{256} + 297$ (format `SS2`) untuk membagi DEK 32-byte (`2-of-3` pada vault, `k-of-n` pada segel cadangan).
        - **Proteksi Kunci Privat:** `scrypt` + `Fernet` pada berkas `.key` terpisah dari SQLite.
        - **Batasan Prototipe:** SQLite lokal bukan penyimpanan immutable terhadap akses tulis langsung ke file `.db`; direktori share default berada pada satu host kecuali dikonfigurasi via `JEJAKBUKTI_SHARE{1,2,3}_DIR`.
        """
    )


# ------------------------------------------------------------------ @11 Pusat Demonstrasi
def page_demo_center():
    render_header("@11 Pusat Demonstrasi JEJAKBUKTI", "Demonstrasi interaktif terisolasi 7 tahap alur utama dan Shamir k-of-n.")
    st.markdown(f"Mode Isolasi: {status_badge('DATA DEMO')}", unsafe_allow_html=True)

    cfg = st.selectbox("Konfigurasi Shamir Demo", ["2-of-3", "3-of-5", "5-of-7"])
    k, n = map(int, cfg.split("-of-"))
    collected = st.slider("Jumlah Share Terkumpul untuk Simulasi Rekonstruksi", min_value=1, max_value=n, value=k)
    c1, c2, c3 = st.columns(3)
    c1.metric("Total Shares (n)", n)
    c2.metric("Threshold (k)", k)
    c3.metric("Terkumpul", collected)

    if st.button("Jalankan Demonstrasi Backend Terisolasi", type="primary"):
        tmp = tempfile.mkdtemp(prefix="jb_demo_")
        prev = os.environ.get("CAPSTONE_DATA")
        os.environ["CAPSTONE_DATA"] = tmp
        try:
            db.init()
            adm_id = service.register_officer("demo_admin", "ADMIN", "DemoPass123!")
            adm = service.login(adm_id, "DemoPass123!")
            sample = b"JEJAKBUKTI-DEMO-PAYLOAD-2026"
            res = service.register_batch(adm, [("demo.log", sample)], "DEMO-CASE", "Demo")
            dek_demo = os.urandom(32)
            shares = sharing.split(dek_demo, k, n, f"DEMO-{k}-{n}")
            decoded = [sharing.decode_share(s) for s in shares[:collected]]
            try:
                rec = sharing.combine(decoded)
                shamir_ok = (rec == dek_demo)
            except sharing.ShareError:
                shamir_ok = False
            ver = audit.verify_batch(res["batch_id"])
            st.success(f"Batch Demo `{res['batch_id']}` terverifikasi ({ver['algorithm']}).")
            st.markdown(
                f"Rekonstruksi Shamir ({collected}/{n}, threshold {k}): "
                f"{status_badge('VALID' if shamir_ok else 'INVALID')}",
                unsafe_allow_html=True,
            )
        finally:
            if prev is None:
                os.environ.pop("CAPSTONE_DATA", None)
            else:
                os.environ["CAPSTONE_DATA"] = prev
            shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ Router & Sidebar
def main():
    u = _user()
    has_officers = bool(service.list_officers())
    inject_theme(u["role"] if u else None, hide_sidebar=(u is None))

    if not u:
        if not has_officers or st.session_state.get("show_bootstrap"):
            page_bootstrap_admin()
        else:
            page_login()
        return

    st.sidebar.markdown(
        """
        <div style="padding:6px 4px 12px 4px;border-bottom:1px solid rgba(164,178,218,0.18);margin-bottom:12px;">
            <div style="font-size:1.15rem;font-weight:800;letter-spacing:0.04em;color:#F8FAFC;">🔐 JEJAKBUKTI</div>
            <div style="font-size:0.74rem;color:#94A3B8;margin-top:2px;">Setiap Bukti Punya Jejak.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if signer.pq_available():
        st.sidebar.markdown(f"{status_badge('VALID')} <span class='jb-mono'>{signer.default_algorithm()}</span>", unsafe_allow_html=True)
    else:
        st.sidebar.markdown(f"{status_badge('INCOMPLETE')} <span class='jb-mono'>ECDSA-P256</span>", unsafe_allow_html=True)

    if u:
        st.sidebar.markdown(
            f"<div class='jb-card' style='padding:10px 12px;margin-top:10px;'>"
            f"<div style='font-weight:700;color:#F8FAFC;'>{u['name']}</div>"
            f"<div style='margin-top:4px;'>{status_badge(u['role'])}</div>"
            f"</div>",
            unsafe_allow_html=True,
        )
        if st.sidebar.button("Keluar", use_container_width=True):
            st.session_state.pop("user", None)
            st.session_state.pop("nav_page", None)
            st.rerun()

    has_officers = bool(service.list_officers())
    if not u:
        nav_pages = ["@02 Inisialisasi Administrator Pertama"] if not has_officers else ["@01 Masuk ke JEJAKBUKTI"]
    elif u["role"] == "ADMIN":
        nav_pages = [
            "@03 Ringkasan Administrator", "@04 Daftarkan Bukti", "@05 Serah Terima & Custody",
            "@06 Riwayat & Verifikasi", "@07 Checkpoint Merkle", "@08 Uji Manipulasi (Lab)",
            "@09 Manajemen Pengguna & Kunci", "@10 Panduan & SOP", "@11 Pusat Demonstrasi JEJAKBUKTI",
        ]
    elif u["role"] == "PETUGAS":
        nav_pages = [
            "@03 Ringkasan Petugas / Custodian", "@04 Daftarkan Bukti", "@05 Serah Terima & Custody",
            "@06 Riwayat & Verifikasi", "@07 Checkpoint Merkle", "@10 Panduan & SOP",
            "@11 Pusat Demonstrasi JEJAKBUKTI",
        ]
    else:
        nav_pages = [
            "@03 Ringkasan Auditor", "@06 Riwayat & Verifikasi", "@07 Checkpoint Merkle",
            "@10 Panduan & SOP", "@11 Pusat Demonstrasi JEJAKBUKTI",
        ]

    if st.session_state.get("nav_page") not in nav_pages:
        st.session_state["nav_page"] = nav_pages[0]
    st.sidebar.markdown("<div style='font-size:0.72rem;color:#94A3B8;letter-spacing:0.1em;margin:10px 0 6px 0;font-weight:700;'>NAVIGASI</div>", unsafe_allow_html=True)
    for npage in nav_pages:
        is_active = st.session_state["nav_page"] == npage
        if st.sidebar.button(npage, key=f"nav_{npage}", type="primary" if is_active else "secondary", use_container_width=True):
            st.session_state["nav_page"] = npage
            st.rerun()
    selected = st.session_state["nav_page"]
    routes = {
        "@01 Masuk ke JEJAKBUKTI": page_login,
        "@02 Inisialisasi Administrator Pertama": page_bootstrap_admin,
        "@03 Ringkasan Administrator": page_dashboard_admin,
        "@03 Ringkasan Petugas / Custodian": page_dashboard_petugas,
        "@03 Ringkasan Auditor": page_dashboard_auditor,
        "@04 Daftarkan Bukti": page_register_evidence,
        "@05 Serah Terima & Custody": page_handover,
        "@06 Riwayat & Verifikasi": page_verify,
        "@07 Checkpoint Merkle": page_merkle_checkpoint,
        "@08 Uji Manipulasi (Lab)": page_tamper_lab,
        "@09 Manajemen Pengguna & Kunci": page_users_keys,
        "@10 Panduan & SOP": page_sop,
        "@11 Pusat Demonstrasi JEJAKBUKTI": page_demo_center,
    }
    routes[selected]()


if __name__ == "__main__":
    main()
