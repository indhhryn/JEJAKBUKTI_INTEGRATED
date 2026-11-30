"""Midnight Galaxy — Forensic Command Center UI components & CSS (offline-safe)."""
from __future__ import annotations

import streamlit as st

ROLE_COLORS = {
    "ADMIN": "#8B5CF6",    # Violet
    "PETUGAS": "#22D3EE",  # Cyan
    "AUDITOR": "#34D399",  # Emerald
}

STATUS_COLORS = {
    "VALID": ("#34D399", "rgba(52, 211, 153, 0.14)"),
    "LULUS": ("#34D399", "rgba(52, 211, 153, 0.14)"),
    "ACCEPTED": ("#34D399", "rgba(52, 211, 153, 0.14)"),
    "INVALID": ("#F87171", "rgba(248, 113, 113, 0.14)"),
    "GAGAL": ("#F87171", "rgba(248, 113, 113, 0.14)"),
    "REJECTED": ("#F87171", "rgba(248, 113, 113, 0.14)"),
    "INCOMPLETE": ("#FBBF24", "rgba(251, 191, 36, 0.14)"),
    "PENDING": ("#FBBF24", "rgba(251, 191, 36, 0.14)"),
    "NOT CHECKED": ("#60A5FA", "rgba(96, 165, 250, 0.14)"),
    "BELUM DIJALANKAN": ("#60A5FA", "rgba(96, 165, 250, 0.14)"),
    "DATA DEMO": ("#FBBF24", "rgba(251, 191, 36, 0.14)"),
}


def inject_theme(role: str | None = None, hide_sidebar: bool = False) -> None:
    accent = ROLE_COLORS.get(role or "", "#8B5CF6")
    sidebar_css = "section[data-testid='stSidebar'] { display: none !important; }" if hide_sidebar else ""
    st.markdown(
        f"""
        <style>
        header[data-testid="stHeader"], .stDeployButton, #MainMenu, footer {{
            display: none !important;
            visibility: hidden !important;
        }}
        .block-container {{
            padding-top: 1.4rem !important;
            padding-bottom: 2rem !important;
            max-width: 1360px !important;
        }}
        {sidebar_css}
        :root {{
            --jb-bg: #080B18;
            --jb-sidebar: #10172B;
            --jb-surface: #151D35;
            --jb-elevated: #1B2745;
            --jb-accent: {accent};
            --jb-border: rgba(164, 178, 218, 0.20);
        }}
        .stApp {{
            background: radial-gradient(circle at 15% 10%, rgba(139, 92, 246, 0.08), transparent 38%),
                        radial-gradient(circle at 85% 15%, rgba(34, 211, 238, 0.06), transparent 35%),
                        var(--jb-bg);
            color: #F8FAFC;
            font-family: 'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        }}
        section[data-testid="stSidebar"] {{
            background-color: var(--jb-sidebar);
            border-right: 1px solid var(--jb-border);
        }}
        section[data-testid="stSidebar"] .stButton > button {{
            justify-content: flex-start;
            text-align: left;
            border-radius: 8px;
            border: 1px solid transparent;
            background-color: transparent;
            color: #CBD5E1;
            font-weight: 500;
            padding: 0.48rem 0.75rem;
            transition: all 0.15s ease;
        }}
        section[data-testid="stSidebar"] .stButton > button:hover {{
            background-color: rgba(27, 39, 69, 0.85);
            border-color: var(--jb-border);
            color: #F8FAFC;
        }}
        section[data-testid="stSidebar"] .stButton > button[kind="primary"] {{
            background: linear-gradient(90deg, {accent}26, rgba(21, 29, 53, 0.95)) !important;
            border: 1px solid {accent}66 !important;
            border-left: 3px solid {accent} !important;
            color: #F8FAFC !important;
            font-weight: 600 !important;
        }}
        .jb-hero {{
            background: linear-gradient(135deg, rgba(21, 29, 53, 0.96), rgba(27, 39, 69, 0.88));
            border: 1px solid var(--jb-border);
            border-left: 4px solid var(--jb-accent);
            border-radius: 14px;
            padding: 20px 24px;
            margin-bottom: 18px;
        }}
        .jb-kpi {{
            background-color: var(--jb-surface);
            border: 1px solid var(--jb-border);
            border-top: 3px solid var(--jb-accent);
            border-radius: 12px;
            padding: 14px 16px;
            margin-bottom: 10px;
        }}
        .jb-kpi-label {{
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: #94A3B8;
            font-weight: 600;
        }}
        .jb-kpi-val {{
            font-size: 1.55rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 4px 0 2px 0;
        }}
        .jb-kpi-sub {{
            font-family: 'JetBrains Mono', ui-monospace, Consolas, monospace;
            font-size: 0.76rem;
            color: #CBD5E1;
        }}
        .jb-card {{
            background-color: var(--jb-surface);
            border: 1px solid var(--jb-border);
            border-radius: 12px;
            padding: 16px 20px;
            margin-bottom: 14px;
        }}
        .jb-mono {{
            font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Consolas, monospace;
            font-size: 0.83rem;
            color: #CBD5E1;
            word-break: break-all;
        }}
        .jb-badge {{
            display: inline-block;
            padding: 2px 10px;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 600;
            letter-spacing: 0.04em;
        }}
        div[data-testid="stForm"] {{
            background-color: var(--jb-surface);
            border: 1px solid var(--jb-border);
            border-radius: 14px;
            padding: 20px 22px;
        }}
        div[data-testid="stForm"] input, div[data-testid="stSelectbox"] > div > div {{
            background-color: var(--jb-elevated) !important;
            color: #F8FAFC !important;
            border-color: var(--jb-border) !important;
        }}
        button[kind="primary"] {{
            background: linear-gradient(135deg, var(--jb-accent), #6D28D9) !important;
            border-color: var(--jb-accent) !important;
            color: #FFFFFF !important;
            font-weight: 700 !important;
            border-radius: 10px !important;
        }}
        .jb-topbar {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px 20px;
            background: rgba(16, 23, 43, 0.9);
            border: 1px solid var(--jb-border);
            border-radius: 12px;
            margin-bottom: 22px;
        }}
        .jb-grad-title {{
            font-size: 2.05rem;
            font-weight: 800;
            line-height: 1.18;
            background: linear-gradient(90deg, #F8FAFC 0%, #A78BFA 55%, #22D3EE 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin: 10px 0;
        }}
        .jb-feat-card {{
            background-color: var(--jb-surface);
            border: 1px solid var(--jb-border);
            border-radius: 12px;
            padding: 14px 16px;
            height: 100%;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def status_badge(label: str) -> str:
    fg, bg = STATUS_COLORS.get(label.upper(), ("#CBD5E1", "rgba(148, 163, 184, 0.15)"))
    return f'<span class="jb-badge" style="color:{fg};background:{bg};border:1px solid {fg}55;">{label}</span>'


def render_header(title: str, subtitle: str, role: str | None = None) -> None:
    role_tag = f" &nbsp;{status_badge(role)}" if role else ""
    st.markdown(
        f"""
        <div class="jb-hero">
            <div style="font-size:0.75rem;letter-spacing:0.12em;color:#94A3B8;font-weight:700;">
                JEJAKBUKTI · FORENSIC COMMAND CENTER{role_tag}
            </div>
            <h2 style="margin:6px 0 4px 0;font-size:1.55rem;color:#F8FAFC;">{title}</h2>
            <div style="color:#CBD5E1;font-size:0.92rem;">{subtitle}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def kpi_card(label: str, value: str | int, sub: str = "") -> None:
    st.markdown(
        f"""
        <div class="jb-kpi">
            <div class="jb-kpi-label">{label}</div>
            <div class="jb-kpi-val">{value}</div>
            <div class="jb-kpi-sub">{sub}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
