"""
=====================================================
🇦🇪 UAE SOC Defense - Premium Cyber Dashboard
المطور: محمد الزعابي
=====================================================
هالملف هو الواجهة الرئيسية لمركز العمليات الأمنية
داشبورد سايبري فخم بتصميم داكن واحترافي
=====================================================
"""

# === استيراد المكتبات ===
import streamlit as st
import requests
import json
import time
import random
import hashlib
from datetime import datetime, timedelta
from typing import Optional, Dict, List

import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import folium
from streamlit_folium import st_folium

# === إعدادات الصفحة الأساسية ===
st.set_page_config(
    page_title="🇦🇪 UAE SOC Defense | Mohammed Alzaabi",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# === رابط السيرفر ===
API_BASE = "http://127.0.0.1:8000"

# =====================================================
# CSS المخصص - التصميم السايبري الفخم
# هني كل السحر البصري - الألوان والتوهجات والتأثيرات
# =====================================================

CYBER_CSS = """
<style>
    /* === الخلفية الرئيسية - أسود فضائي عميق === */
    .stApp {
        background: linear-gradient(135deg, #0a0a0f 0%, #0d1117 25%, #0a0e14 50%, #060810 75%, #0a0a0f 100%);
        color: #e0e0e0;
    }

    /* === إخفاء عناصر Streamlit الافتراضية === */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {
        visibility: visible !important;
        background: transparent !important;
    }

    /* نخلي زر فتح وإغلاق الشريط الجانبي ظاهر */
    [data-testid="stSidebarCollapsedControl"],
    [data-testid="stSidebarCollapseButton"] {
        display: flex !important;
        visibility: visible !important;
        opacity: 1 !important;
        z-index: 999999 !important;
    }

    [data-testid="stSidebarCollapsedControl"] button,
    [data-testid="stSidebarCollapseButton"] button {
        display: flex !important;
        visibility: visible !important;
        opacity: 1 !important;
    }
    .stDeployButton {display: none;}

    /* === الشريط الجانبي - تصميم زجاجي === */
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1117 0%, #0a0e14 50%, #060810 100%) !important;
        border-right: 1px solid rgba(0, 255, 204, 0.15);
        box-shadow: 4px 0 20px rgba(0, 255, 204, 0.05);
    }

    [data-testid="stSidebar"] .stMarkdown {
        color: #e0e0e0;
    }

    /* === العنوان الرئيسي مع توهج نيون === */
    .cyber-main-title {
        text-align: center;
        padding: 25px 20px;
        background: linear-gradient(135deg, rgba(0,255,204,0.08) 0%, rgba(0,0,0,0.4) 50%, rgba(0,255,204,0.08) 100%);
        border: 1px solid rgba(0, 255, 204, 0.3);
        border-radius: 16px;
        margin-bottom: 30px;
        box-shadow: 0 0 30px rgba(0, 255, 204, 0.1), inset 0 0 30px rgba(0, 255, 204, 0.03);
        position: relative;
        overflow: hidden;
    }

    .cyber-main-title::before {
        content: '';
        position: absolute;
        top: 0;
        left: -100%;
        width: 100%;
        height: 100%;
        background: linear-gradient(90deg, transparent, rgba(0,255,204,0.05), transparent);
        animation: shimmer 3s infinite;
    }

    @keyframes shimmer {
        0% { left: -100%; }
        100% { left: 100%; }
    }

    .cyber-main-title h1 {
        color: #00ffcc;
        font-size: 2.2em;
        font-weight: 800;
        text-shadow: 0 0 20px rgba(0, 255, 204, 0.5), 0 0 40px rgba(0, 255, 204, 0.3);
        margin: 0;
        letter-spacing: 2px;
    }

    .cyber-main-title .subtitle {
        color: #8899aa;
        font-size: 1em;
        margin-top: 8px;
        letter-spacing: 4px;
        text-transform: uppercase;
    }

    .cyber-main-title .flag {
        font-size: 2em;
    }

    /* === بطاقات الإحصائيات - Glassmorphism === */
    .stat-card {
        background: linear-gradient(135deg, rgba(13,17,23,0.9) 0%, rgba(10,14,20,0.95) 100%);
        border: 1px solid rgba(0, 255, 204, 0.2);
        border-radius: 16px;
        padding: 24px;
        text-align: center;
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        box-shadow: 0 8px 32px rgba(0, 0, 0, 0.4), 0 0 15px rgba(0, 255, 204, 0.05);
        transition: all 0.3s ease;
        position: relative;
        overflow: hidden;
    }

    .stat-card:hover {
        border-color: rgba(0, 255, 204, 0.5);
        box-shadow: 0 8px 32px rgba(0, 0, 0, 0.4), 0 0 25px rgba(0, 255, 204, 0.15);
        transform: translateY(-2px);
    }

    .stat-card .stat-value {
        font-size: 2.8em;
        font-weight: 800;
        color: #00ffcc;
        text-shadow: 0 0 15px rgba(0, 255, 204, 0.4);
        margin: 8px 0;
    }

    .stat-card .stat-label {
        font-size: 0.9em;
        color: #8899aa;
        text-transform: uppercase;
        letter-spacing: 2px;
        font-weight: 600;
    }

    .stat-card .stat-icon {
        font-size: 2em;
        margin-bottom: 5px;
    }

    /* === بطاقة حرجة - أحمر === */
    .stat-card-critical {
        background: linear-gradient(135deg, rgba(255,50,50,0.08) 0%, rgba(13,17,23,0.95) 100%);
        border: 1px solid rgba(255, 50, 50, 0.3);
        border-radius: 16px;
        padding: 24px;
        text-align: center;
        box-shadow: 0 0 20px rgba(255, 50, 50, 0.1);
    }

    .stat-card-critical .stat-value {
        font-size: 2.8em;
        font-weight: 800;
        color: #ff3232;
        text-shadow: 0 0 15px rgba(255, 50, 50, 0.5);
        margin: 8px 0;
    }

    .stat-card-critical .stat-label {
        font-size: 0.9em;
        color: #cc8888;
        text-transform: uppercase;
        letter-spacing: 2px;
    }

    /* === بطاقة تحذيرية - برتقالي === */
    .stat-card-warning {
        background: linear-gradient(135deg, rgba(255,165,0,0.08) 0%, rgba(13,17,23,0.95) 100%);
        border: 1px solid rgba(255, 165, 0, 0.3);
        border-radius: 16px;
        padding: 24px;
        text-align: center;
        box-shadow: 0 0 20px rgba(255, 165, 0, 0.1);
    }

    .stat-card-warning .stat-value {
        font-size: 2.8em;
        font-weight: 800;
        color: #ffa500;
        text-shadow: 0 0 15px rgba(255, 165, 0, 0.5);
        margin: 8px 0;
    }

    .stat-card-warning .stat-label {
        font-size: 0.9em;
        color: #ccaa66;
        text-transform: uppercase;
        letter-spacing: 2px;
    }

    /* === حاوية الحالة - Status Container === */
    .status-container {
        padding: 30px;
        border-radius: 20px;
        text-align: center;
        margin: 15px 0;
        position: relative;
        overflow: hidden;
    }

    .status-operational {
        background: linear-gradient(135deg, rgba(0,255,100,0.05) 0%, rgba(0,0,0,0.3) 100%);
        border: 2px solid rgba(0, 255, 100, 0.4);
        box-shadow: 0 0 30px rgba(0, 255, 100, 0.1), inset 0 0 30px rgba(0, 255, 100, 0.02);
    }

    .status-isolated {
        background: linear-gradient(135deg, rgba(255,50,50,0.1) 0%, rgba(0,0,0,0.3) 100%);
        border: 2px solid rgba(255, 50, 50, 0.5);
        box-shadow: 0 0 30px rgba(255, 50, 50, 0.15), inset 0 0 30px rgba(255, 50, 50, 0.03);
        animation: pulse-red 2s infinite;
    }

    @keyframes pulse-red {
        0%, 100% { box-shadow: 0 0 30px rgba(255, 50, 50, 0.15); }
        50% { box-shadow: 0 0 50px rgba(255, 50, 50, 0.3); }
    }

    .status-text-green {
        color: #00ff64;
        font-size: 2em;
        font-weight: 800;
        text-shadow: 0 0 20px rgba(0, 255, 100, 0.5);
    }

    .status-text-red {
        color: #ff3232;
        font-size: 2em;
        font-weight: 800;
        text-shadow: 0 0 20px rgba(255, 50, 50, 0.5);
        animation: blink 1s infinite;
    }

    @keyframes blink {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.7; }
    }

    /* === جدول الحوادث === */
    .incident-table {
        width: 100%;
        border-collapse: separate;
        border-spacing: 0 8px;
    }

    /* === حاوية الهاكر - Red Team === */
    .hacker-console {
        background: linear-gradient(135deg, rgba(255,0,0,0.05) 0%, rgba(0,0,0,0.6) 50%, rgba(255,0,0,0.05) 100%);
        border: 2px solid rgba(255, 0, 0, 0.3);
        border-radius: 20px;
        padding: 30px;
        margin: 20px 0;
        box-shadow: 0 0 40px rgba(255, 0, 0, 0.1);
        position: relative;
    }

    .hacker-console::before {
        content: '💀 ADVERSARY CONSOLE 💀';
        position: absolute;
        top: -15px;
        left: 50%;
        transform: translateX(-50%);
        background: #0d1117;
        padding: 5px 20px;
        color: #ff3232;
        font-weight: 800;
        font-size: 0.9em;
        letter-spacing: 3px;
        border: 1px solid rgba(255, 0, 0, 0.3);
        border-radius: 8px;
    }

    .hacker-title {
        color: #ff3232;
        text-align: center;
        font-size: 1.8em;
        font-weight: 800;
        text-shadow: 0 0 20px rgba(255, 0, 0, 0.5);
        margin: 15px 0;
    }

    /* === قسم Glassmorphism عام === */
    .glass-panel {
        background: rgba(13, 17, 23, 0.8);
        border: 1px solid rgba(0, 255, 204, 0.15);
        border-radius: 16px;
        padding: 25px;
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
        margin: 15px 0;
    }

    .glass-panel h3 {
        color: #00ffcc;
        border-bottom: 1px solid rgba(0, 255, 204, 0.2);
        padding-bottom: 10px;
        margin-bottom: 15px;
    }

    /* === الفوتر === */
    .cyber-footer {
        text-align: center;
        padding: 20px;
        margin-top: 40px;
        border-top: 1px solid rgba(0, 255, 204, 0.15);
        color: #556677;
    }

    .cyber-footer .brand {
        color: #00ffcc;
        font-weight: 700;
    }

    /* === Scrollbar مخصص === */
    ::-webkit-scrollbar {
        width: 8px;
        height: 8px;
    }
    ::-webkit-scrollbar-track {
        background: #0a0e14;
    }
    ::-webkit-scrollbar-thumb {
        background: rgba(0, 255, 204, 0.3);
        border-radius: 4px;
    }
    ::-webkit-scrollbar-thumb:hover {
        background: rgba(0, 255, 204, 0.5);
    }

    /* === أزرار مخصصة === */
    .stButton > button {
        background: linear-gradient(135deg, rgba(0,255,204,0.1) 0%, rgba(0,255,204,0.05) 100%);
        border: 1px solid rgba(0, 255, 204, 0.3);
        color: #00ffcc;
        border-radius: 12px;
        padding: 10px 24px;
        font-weight: 700;
        letter-spacing: 1px;
        transition: all 0.3s ease;
    }

    .stButton > button:hover {
        background: linear-gradient(135deg, rgba(0,255,204,0.2) 0%, rgba(0,255,204,0.1) 100%);
        border-color: rgba(0, 255, 204, 0.6);
        box-shadow: 0 0 20px rgba(0, 255, 204, 0.2);
        color: #00ffcc;
    }

    /* === Select box و Input مخصص === */
    .stSelectbox > div > div {
        background-color: rgba(13, 17, 23, 0.9) !important;
        border: 1px solid rgba(0, 255, 204, 0.2) !important;
        border-radius: 10px !important;
        color: #e0e0e0 !important;
    }

    .stTextInput > div > div > input {
        background-color: rgba(13, 17, 23, 0.9) !important;
        border: 1px solid rgba(0, 255, 204, 0.2) !important;
        border-radius: 10px !important;
        color: #e0e0e0 !important;
    }

    /* === Metric مخصص === */
    [data-testid="stMetricValue"] {
        color: #00ffcc !important;
        font-weight: 800 !important;
    }

    [data-testid="stMetricLabel"] {
        color: #8899aa !important;
    }

    /* === تنسيق الـ Tabs === */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        background-color: rgba(13, 17, 23, 0.5);
        border-radius: 12px;
        padding: 5px;
    }

    .stTabs [data-baseweb="tab"] {
        background-color: transparent;
        border: 1px solid rgba(0, 255, 204, 0.1);
        border-radius: 8px;
        color: #8899aa;
        padding: 8px 16px;
    }

    .stTabs [data-baseweb="tab"]:hover {
        background-color: rgba(0, 255, 204, 0.05);
        color: #00ffcc;
    }

    .stTabs [aria-selected="true"] {
        background-color: rgba(0, 255, 204, 0.1) !important;
        border-color: rgba(0, 255, 204, 0.4) !important;
        color: #00ffcc !important;
    }

    /* === نقطة وامضة === */
    .live-dot {
        display: inline-block;
        width: 10px;
        height: 10px;
        border-radius: 50%;
        background: #00ff64;
        box-shadow: 0 0 10px #00ff64;
        animation: live-pulse 1.5s infinite;
        margin-right: 8px;
    }

    @keyframes live-pulse {
        0%, 100% { opacity: 1; box-shadow: 0 0 10px #00ff64; }
        50% { opacity: 0.5; box-shadow: 0 0 20px #00ff64; }
    }

    /* === Expander مخصص === */
    .streamlit-expanderHeader {
        background-color: rgba(13, 17, 23, 0.8) !important;
        border: 1px solid rgba(0, 255, 204, 0.15) !important;
        border-radius: 10px !important;
        color: #00ffcc !important;
    }

    /* === تنسيق الـ DataFrame === */
    .stDataFrame {
        border: 1px solid rgba(0, 255, 204, 0.15);
        border-radius: 12px;
        overflow: hidden;
    }

    /* شريط التحميل المخصص */
    .sidebar-brand {
        text-align: center;
        padding: 20px 10px;
        border-bottom: 1px solid rgba(0, 255, 204, 0.15);
        margin-bottom: 20px;
    }

    .sidebar-brand .brand-title {
        color: #00ffcc;
        font-size: 1.4em;
        font-weight: 800;
        text-shadow: 0 0 15px rgba(0, 255, 204, 0.3);
    }

    .sidebar-brand .brand-sub {
        color: #667788;
        font-size: 0.8em;
        letter-spacing: 2px;
        margin-top: 4px;
    }

    .severity-critical { color: #ff3232; font-weight: 800; }
    .severity-high { color: #ff8c00; font-weight: 700; }
    .severity-medium { color: #ffd700; font-weight: 600; }
    .severity-low { color: #00ff64; font-weight: 500; }

    .kpi-section-title {
        display: flex;
        align-items: center;
        gap: 10px;
        margin: 22px 0 12px 0;
        padding: 12px 16px;
        background: linear-gradient(
            90deg,
            rgba(0, 255, 204, 0.08),
            rgba(0, 255, 204, 0.02),
            transparent
        );
        border-left: 3px solid #00ffcc;
        border-bottom: 1px solid rgba(0, 255, 204, 0.12);
        border-radius: 0 10px 10px 0;
        color: #00ffcc;
        letter-spacing: 1px;
    }

    .kpi-section-title span {
        font-size: 1.2em;
    }

    .kpi-section-title strong {
        font-size: 1em;
    }

    .kpi-section-title small {
        color: #718294;
        font-size: 0.72em;
        margin-left: auto;
        letter-spacing: 0;
    }

    .stat-card,
    .stat-card-critical,
    .stat-card-warning {
        min-height: 178px;
        display: flex;
        flex-direction: column;
        justify-content: center;
    }

</style>
"""

# === نطبق الـ CSS ===
st.markdown(CYBER_CSS, unsafe_allow_html=True)


# =====================================================
# دوال مساعدة - Helper Functions
# =====================================================

def api_call(method: str, endpoint: str, data: dict = None, params: dict = None) -> Optional[dict]:
    """
    نسوي طلب للـ API
    نتعامل مع كل الأخطاء بشكل نظيف
    """
    try:
        url = f"{API_BASE}{endpoint}"
        if method == "GET":
            response = requests.get(url, params=params, timeout=10)
        elif method == "POST":
            response = requests.post(url, json=data, timeout=10)
        elif method == "PUT":
            response = requests.put(url, json=data, timeout=10)
        else:
            return None

        if response.status_code == 200:
            return response.json()
        else:
            return None
    except requests.exceptions.ConnectionError:
        return None
    except Exception:
        return None


def get_severity_color(severity: str) -> str:
    """نرجع اللون حسب مستوى الخطورة"""
    colors = {
        "CRITICAL": "#ff3232",
        "HIGH": "#ff8c00",
        "MEDIUM": "#ffd700",
        "LOW": "#00ff64"
    }
    return colors.get(severity, "#8899aa")


def get_severity_emoji(severity: str) -> str:
    """نرجع الإيموجي حسب مستوى الخطورة"""
    emojis = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢"
    }
    return emojis.get(severity, "⚪")


def render_stat_card(icon: str, value, label: str, card_type: str = "normal"):
    """نرسم بطاقة إحصائيات فخمة"""
    css_class = {
        "normal": "stat-card",
        "critical": "stat-card-critical",
        "warning": "stat-card-warning"
    }.get(card_type, "stat-card")

    st.markdown(f"""
    <div class="{css_class}">
        <div class="stat-icon">{icon}</div>
        <div class="stat-value">{value}</div>
        <div class="stat-label">{label}</div>
    </div>
    """, unsafe_allow_html=True)


def render_main_header():
    """نرسم الهيدر الرئيسي الفخم"""
    st.markdown("""
    <div class="cyber-main-title">
        <div class="flag">🇦🇪</div>
        <h1>UAE SOC DEFENSE</h1>
        <div class="subtitle">Cyber Operations Center • by Mohammed Alzaabi</div>
        <div style="margin-top: 10px; color: #334455; font-size: 0.75em; letter-spacing: 3px;">
            THREAT DETECTION • INCIDENT RESPONSE • CYBER INTELLIGENCE
        </div>
    </div>
    """, unsafe_allow_html=True)


def render_footer():
    """نرسم الفوتر"""
    st.markdown("""
    <div class="cyber-footer">
        <div>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</div>
        <div style="margin: 10px 0;">
            🇦🇪 <span class="brand">UAE SOC Defense</span> • Developed by <span class="brand">Mohammed Alzaabi</span>
        </div>
        <div style="font-size: 0.75em; color: #334455;">
            🛡️ Protecting UAE Digital Infrastructure • All Rights Reserved © 2024
        </div>
    </div>
    """, unsafe_allow_html=True)


# =====================================================
# الشريط الجانبي - Premium Sidebar
# =====================================================

def render_sidebar():
    """
    نرسم الشريط الجانبي مع الدخول والتنقل.
    مفاتيح حقول الإدخال منفصلة عن بيانات الجلسة عشان ما يصير تعارض.
    """
    with st.sidebar:
        # نعرض هوية المنصة في الشريط الجانبي
        st.markdown("""
        <div class="sidebar-brand">
            <div style="font-size: 3em;">🇦🇪</div>
            <div class="brand-title">UAE SOC Defense</div>
            <div class="brand-sub">by Mohammed Alzaabi</div>
            <div style="margin-top: 8px;">
                <span class="live-dot"></span>
                <span style="color: #00ff64; font-size: 0.8em; font-weight: 600;">
                    SYSTEM ACTIVE
                </span>
            </div>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("---")

        # المستخدم يختار نوع التشغيل
        mode = st.selectbox(
            "🎯 Select Operation Mode",
            [
                "🔐 SOC Analysts Mode",
                "💀 Red Team / Hacker Panel"
            ],
            key="mode_selector"
        )

        st.markdown("---")

        # =========================================
        # دخول محللي مركز العمليات الأمنية
        # =========================================
        if mode == "🔐 SOC Analysts Mode":
            st.markdown("### 👤 Analyst Login")

            # هذي مفاتيح للـ widgets فقط، ومب مفاتيح هوية الجلسة
            login_analyst_name = st.text_input(
                "Your Name",
                placeholder="Enter your name...",
                key="login_analyst_name"
            )

            login_analyst_tier = st.selectbox(
                "🏷️ Select Your Tier",
                [
                    "Tier 1: L1 - Monitoring & Classification",
                    "Tier 2: L2 - Incident Response & Mitigation",
                    "Tier 3: L3 - AI Threat Intel & Mapping"
                ],
                key="login_analyst_tier"
            )

            if st.button(
                "🔑 Login to SOC",
                use_container_width=True,
                key="analyst_login_button"
            ):
                clean_analyst_name = login_analyst_name.strip()

                if clean_analyst_name:
                    # نخزن بيانات الدخول في مفاتيح جلسة منفصلة
                    st.session_state["logged_in"] = True
                    st.session_state["user_type"] = "analyst"
                    st.session_state["analyst_name"] = clean_analyst_name
                    st.session_state["analyst_tier"] = login_analyst_tier
                    st.session_state["login_time"] = datetime.utcnow().isoformat()

                    # نطلع المستوى المختصر حق سجل التدقيق
                    tier_short = login_analyst_tier.split(":")[0].strip()

                    # نسجل دخول المحلل في الباكند
                    api_call("POST", "/api/audit-logs", {
                        "actor": clean_analyst_name,
                        "role": tier_short,
                        "action": f"LOGIN - {login_analyst_tier}",
                        "details": (
                            f"Analyst {clean_analyst_name} logged into "
                            "UAE SOC Defense Dashboard"
                        ),
                        "ip_address": "Dashboard_Client"
                    })

                    st.success(f"✅ Welcome, {clean_analyst_name}!")
                    st.rerun()
                else:
                    st.error("❌ Please enter your name")

        # =========================================
        # دخول فريق المحاكاة الهجومية
        # =========================================
        else:
            st.markdown("### 💀 Red Team Login")

            st.markdown("""
            <div style="background: rgba(255,0,0,0.05);
                        border: 1px solid rgba(255,0,0,0.2);
                        border-radius: 10px;
                        padding: 10px;
                        margin: 10px 0;
                        text-align: center;">
                <span style="color: #ff3232; font-size: 0.8em;">
                    ⚠️ AUTHORIZED PERSONNEL ONLY ⚠️
                </span>
            </div>
            """, unsafe_allow_html=True)

            hacker_user = st.text_input(
                "Username",
                placeholder="admin_hacker",
                key="hacker_user"
            )

            hacker_pass = st.text_input(
                "Password",
                type="password",
                placeholder="redteam_uae",
                key="hacker_pass"
            )

            if st.button(
                "💀 Access Console",
                use_container_width=True,
                key="redteam_login_button"
            ):
                valid_user = hacker_user.strip() == "admin_hacker"
                valid_password = hacker_pass == "redteam_uae"

                if valid_user and valid_password:
                    st.session_state["logged_in"] = True
                    st.session_state["user_type"] = "redteam"
                    st.session_state["analyst_name"] = "RED_TEAM_OPERATOR"
                    st.session_state["analyst_tier"] = "RED_TEAM"
                    st.session_state["login_time"] = datetime.utcnow().isoformat()

                    # نسجل دخول فريق الريد تيم
                    api_call("POST", "/api/audit-logs", {
                        "actor": "RED_TEAM_OPERATOR",
                        "role": "RED_TEAM",
                        "action": "LOGIN - Red Team / Adversary Console",
                        "details": (
                            "Red Team operator accessed the adversary "
                            "simulation panel"
                        ),
                        "ip_address": "Dashboard_Client"
                    })

                    st.success("💀 Access Granted - Welcome to the Dark Side")
                    st.rerun()
                else:
                    st.error("❌ Invalid credentials")

        # =========================================
        # معلومات الجلسة وتسجيل الخروج
        # =========================================
        if st.session_state.get("logged_in"):
            st.markdown("---")
            st.markdown("### 📊 Session Info")

            current_name = st.session_state.get(
                "analyst_name",
                "N/A"
            )
            current_tier = st.session_state.get(
                "analyst_tier",
                "N/A"
            )
            current_login_time = st.session_state.get(
                "login_time",
                "N/A"
            )

            st.markdown(f"**👤** {current_name}")
            st.markdown(f"**🏷️** {current_tier}")
            st.markdown(f"**🕐** {current_login_time[:19]}")

            if st.button(
                "🚪 Logout",
                use_container_width=True,
                key="logout_button"
            ):
                # نسجل الخروج قبل مسح معلومات الجلسة
                api_call("POST", "/api/audit-logs", {
                    "actor": current_name,
                    "role": current_tier,
                    "action": "LOGOUT",
                    "details": (
                        "User logged out from UAE SOC Defense Dashboard"
                    ),
                    "ip_address": "Dashboard_Client"
                })

                # نمسح مفاتيح بيانات الجلسة فقط
                for session_key in [
                    "logged_in",
                    "user_type",
                    "analyst_name",
                    "analyst_tier",
                    "login_time"
                ]:
                    st.session_state.pop(session_key, None)

                st.rerun()

        # فوتر الشريط الجانبي
        st.markdown("---")
        st.markdown("""
        <div style="text-align: center;
                    color: #334455;
                    font-size: 0.7em;
                    padding: 10px;">
            🇦🇪 UAE SOC Defense v3.0<br>
            by Mohammed Alzaabi<br>
            © 2024 All Rights Reserved
        </div>
        """, unsafe_allow_html=True)

    return (
        st.session_state.get("user_type"),
        st.session_state.get("analyst_tier", "")
    )


# =====================================================
# Tier 1: L1 - Monitoring & Classification
# =====================================================

def render_tier1_dashboard():
    """
    داشبورد المحلل المستوى الأول
    المراقبة والتصنيف - يشوف كل الحوادث ويصنفها
    """
    analyst_name = st.session_state.get("analyst_name", "Analyst")

    # الهيدر
    st.markdown(f"""
    <div class="glass-panel">
        <h3>🔍 Tier 1: Monitoring & Classification</h3>
        <p style="color: #8899aa;">Welcome, <span style="color: #00ffcc;">{analyst_name}</span> | 
        Role: L1 - Security Monitoring | <span class="live-dot"></span> Live Feed</p>
    </div>
    """, unsafe_allow_html=True)

    # === الإحصائيات العامة ===
    stats = api_call("GET", "/api/stats")

    if stats:
        # نجيب الأرقام من الباكند ونرتبها قبل العرض
        severity_breakdown = stats.get("severity_breakdown", {})

        total_incidents = stats.get("total_incidents", 0)
        critical_count = severity_breakdown.get("CRITICAL", 0)
        high_count = severity_breakdown.get("HIGH", 0)
        medium_count = severity_breakdown.get("MEDIUM", 0)
        low_count = severity_breakdown.get("LOW", 0)
        average_risk = float(stats.get("average_risk_score", 0) or 0)
        fim_count = stats.get("total_fim_alerts", 0)

        # قسم ملخص الحالة
        st.markdown("""
        <div class="kpi-section-title">
            <span>📡</span>
            <strong>Incident Overview</strong>
            <small>ملخص الحوادث الأمنية</small>
        </div>
        """, unsafe_allow_html=True)

        overview_col1, overview_col2 = st.columns(2, gap="large")

        with overview_col1:
            render_stat_card(
                "🚨",
                total_incidents,
                "Total Incidents"
            )

        with overview_col2:
            render_stat_card(
                "📊",
                f"{average_risk:.0f}",
                "Average Risk Score"
            )

        st.markdown(
            "<div style='height: 18px;'></div>",
            unsafe_allow_html=True
        )

        # قسم مستويات الخطورة
        st.markdown("""
        <div class="kpi-section-title">
            <span>⚠️</span>
            <strong>Severity Matrix</strong>
            <small>توزيع مستويات الخطورة</small>
        </div>
        """, unsafe_allow_html=True)

        severity_col1, severity_col2 = st.columns(2, gap="large")

        with severity_col1:
            render_stat_card(
                "🔴",
                critical_count,
                "Critical",
                "critical"
            )

        with severity_col2:
            render_stat_card(
                "🟠",
                high_count,
                "High",
                "warning"
            )

        severity_col3, severity_col4 = st.columns(2, gap="large")

        with severity_col3:
            render_stat_card(
                "🟡",
                medium_count,
                "Medium",
                "warning"
            )

        with severity_col4:
            render_stat_card(
                "🟢",
                low_count,
                "Low"
            )

        st.markdown(
            "<div style='height: 18px;'></div>",
            unsafe_allow_html=True
        )

        # قسم مراقبة سلامة الملفات
        st.markdown("""
        <div class="kpi-section-title">
            <span>🛡️</span>
            <strong>Integrity Monitoring</strong>
            <small>مراقبة سلامة الملفات</small>
        </div>
        """, unsafe_allow_html=True)

        fim_col1, fim_col2 = st.columns(2, gap="large")

        with fim_col1:
            render_stat_card(
                "📁",
                fim_count,
                "FIM Alerts"
            )

        with fim_col2:
            st.markdown("""
            <div class="glass-panel"
                 style="min-height: 178px;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        text-align: center;
                        margin: 0;">
                <div>
                    <div style="font-size: 2em;">🟢</div>
                    <div style="color: #00ffcc;
                                font-weight: 700;
                                margin-top: 8px;">
                        LIVE MONITORING
                    </div>
                    <div style="color: #718294;
                                font-size: 0.8em;
                                margin-top: 6px;">
                        Agent telemetry is connected
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

    else:
        st.warning(
            "⚠️ Cannot connect to API server. "
            "Make sure app.py is running on port 8000."
        )

    st.markdown("<br>", unsafe_allow_html=True)

    # === التبويبات الرئيسية ===
    tab1, tab2, tab3 = st.tabs(["🚨 Live Incidents", "📁 FIM Alerts", "🔬 VirusTotal Scanner"])

    # === تبويب الحوادث الحية ===
    with tab1:
        st.markdown("""
        <div class="glass-panel">
            <h3><span class="live-dot"></span> Live Security Incidents</h3>
        </div>
        """, unsafe_allow_html=True)

        incidents_data = api_call("GET", "/api/incidents", params={"limit": 50})
        if incidents_data and incidents_data.get("incidents"):
            incidents = incidents_data["incidents"]

            for inc in incidents:
                severity = inc.get("severity", "LOW")
                emoji = get_severity_emoji(severity)
                color = get_severity_color(severity)
                inc_id = inc.get("id", 0)
                status = inc.get("status", "OPEN")
                classification = inc.get("classification", None)

                with st.expander(
                    f"{emoji} #{inc_id} | {inc.get('incident_type', 'N/A')} | {severity} | "
                    f"Risk: {inc.get('risk_score', 0)} | Status: {status}",
                    expanded=False
                ):
                    col_a, col_b = st.columns([3, 1])

                    with col_a:
                        st.markdown(f"""
                        <div style="background: rgba(0,0,0,0.3); border-left: 4px solid {color}; 
                                    padding: 15px; border-radius: 8px; margin: 10px 0;">
                            <p><strong style="color: {color};">📋 Type:</strong> {inc.get('incident_type', 'N/A')}</p>
                            <p><strong style="color: {color};">⚡ Severity:</strong> {severity}</p>
                            <p><strong style="color: {color};">🎯 Risk Score:</strong> {inc.get('risk_score', 0)}/100</p>
                            <p><strong>🌐 Source IP:</strong> {inc.get('source_ip', 'Unknown')}</p>
                            <p><strong>🎯 Target:</strong> {inc.get('target_ip', 'N/A')}</p>
                            <p><strong>📝 Description:</strong> {inc.get('description', 'N/A')}</p>
                            <p><strong>🔍 YARA Match:</strong> {inc.get('yara_match', 'None')}</p>
                            <p><strong>🛡️ VT Score:</strong> {inc.get('vt_score', 'N/A')}</p>
                            <p><strong>🕐 Time:</strong> {inc.get('timestamp', 'N/A')}</p>
                            <p><strong>🗺️ Origin:</strong> {inc.get('country_origin', 'N/A')}</p>
                            <p><strong>📊 MITRE:</strong> {inc.get('mitre_tactic', 'N/A')} - {inc.get('mitre_technique', 'N/A')}</p>
                        </div>
                        """, unsafe_allow_html=True)

                    with col_b:
                        if status == "OPEN":
                            st.markdown("#### 🏷️ Classify This Incident")

                            classify_key = f"classify_{inc_id}"

                            if st.button("✅ True Positive", key=f"tp_{inc_id}", use_container_width=True):
                                result = api_call("PUT", f"/api/incidents/{inc_id}/classify", {
                                    "classification": "TRUE_POSITIVE",
                                    "classified_by": analyst_name
                                })
                                if result:
                                    st.success("✅ Classified as True Positive")
                                    st.rerun()

                            if st.button("❌ False Positive", key=f"fp_{inc_id}", use_container_width=True):
                                result = api_call("PUT", f"/api/incidents/{inc_id}/classify", {
                                    "classification": "FALSE_POSITIVE",
                                    "classified_by": analyst_name
                                })
                                if result:
                                    st.info("❌ Classified as False Positive")
                                    st.rerun()

                            if st.button("⬜ Negative", key=f"neg_{inc_id}", use_container_width=True):
                                result = api_call("PUT", f"/api/incidents/{inc_id}/classify", {
                                    "classification": "NEGATIVE",
                                    "classified_by": analyst_name
                                })
                                if result:
                                    st.warning("⬜ Classified as Negative")
                                    st.rerun()
                        else:
                            st.markdown(f"""
                            <div style="background: rgba(0,255,100,0.05); border: 1px solid rgba(0,255,100,0.3); 
                                        border-radius: 10px; padding: 15px; text-align: center;">
                                <div style="color: #00ff64; font-weight: 700;">✅ CLASSIFIED</div>
                                <div style="color: #aabbcc; margin-top: 5px;">{classification or 'N/A'}</div>
                                <div style="color: #667788; font-size: 0.8em;">by {inc.get('classified_by', 'N/A')}</div>
                            </div>
                            """, unsafe_allow_html=True)
        else:
            st.info("📭 No incidents recorded yet. Waiting for alerts...")

    # === تبويب تنبيهات FIM ===
    with tab2:
        st.markdown("""
        <div class="glass-panel">
            <h3>📁 File Integrity Monitoring Alerts</h3>
        </div>
        """, unsafe_allow_html=True)

        fim_data = api_call("GET", "/api/fim-alerts", params={"limit": 50})
        if fim_data and fim_data.get("fim_alerts"):
            alerts = fim_data["fim_alerts"]

            # جدول التنبيهات
            df = pd.DataFrame(alerts)
            if not df.empty:
                display_cols = ["id", "timestamp", "event_type", "file_path", "file_hash", "risk_score", "yara_match", "status"]
                available_cols = [c for c in display_cols if c in df.columns]
                st.dataframe(
                    df[available_cols],
                    use_container_width=True,
                    height=400
                )

                # رسم بياني للمخاطر
                if "risk_score" in df.columns:
                    fig = px.bar(
                        df.head(20),
                        x="id",
                        y="risk_score",
                        color="risk_score",
                        color_continuous_scale=["#00ff64", "#ffd700", "#ff8c00", "#ff3232"],
                        title="FIM Alert Risk Scores",
                        labels={"id": "Alert ID", "risk_score": "Risk Score"}
                    )
                    fig.update_layout(
                        plot_bgcolor='rgba(0,0,0,0)',
                        paper_bgcolor='rgba(13,17,23,0.8)',
                        font=dict(color='#8899aa'),
                        title_font=dict(color='#00ffcc', size=16),
                        xaxis=dict(gridcolor='rgba(0,255,204,0.05)'),
                        yaxis=dict(gridcolor='rgba(0,255,204,0.05)')
                    )
                    st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("📭 No FIM alerts yet. Start the agent (agent.py) and create files in the monitored directory.")

    # === تبويب VirusTotal ===
    with tab3:
        st.markdown("""
        <div class="glass-panel">
            <h3>🔬 VirusTotal Hash Lookup</h3>
            <p style="color: #667788;">Enter a file SHA256 hash to query VirusTotal multi-engine scan results.</p>
        </div>
        """, unsafe_allow_html=True)

        hash_input = st.text_input(
            "🔑 Enter SHA256 Hash",
            placeholder="e.g., 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            key="vt_hash"
        )

        if st.button("🔍 Scan Hash", use_container_width=True):
            if hash_input:
                with st.spinner("🔍 Querying VirusTotal..."):
                    result = api_call("POST", "/api/virustotal/lookup", {"file_hash": hash_input})
                    if result:
                        status = result.get("status", "UNKNOWN")
                        if status == "MALICIOUS":
                            st.markdown(f"""
                            <div style="background: rgba(255,0,0,0.1); border: 2px solid rgba(255,0,0,0.4);
                                        border-radius: 15px; padding: 25px; text-align: center; margin: 15px 0;">
                                <div style="font-size: 3em;">🚨</div>
                                <div style="color: #ff3232; font-size: 1.8em; font-weight: 800; margin: 10px 0;">
                                    MALICIOUS
                                </div>
                                <div style="color: #ff6666; font-size: 1.3em;">
                                    Score: {result.get('score', 'N/A')}
                                </div>
                                <div style="color: #997777; margin-top: 10px; font-size: 0.9em;">
                                    Hash: {hash_input[:32]}...
                                </div>
                            </div>
                            """, unsafe_allow_html=True)
                        elif status == "CLEAN":
                            st.markdown(f"""
                            <div style="background: rgba(0,255,100,0.05); border: 2px solid rgba(0,255,100,0.3);
                                        border-radius: 15px; padding: 25px; text-align: center; margin: 15px 0;">
                                <div style="font-size: 3em;">✅</div>
                                <div style="color: #00ff64; font-size: 1.8em; font-weight: 800; margin: 10px 0;">
                                    CLEAN
                                </div>
                                <div style="color: #66cc88; font-size: 1.3em;">
                                    Score: {result.get('score', '0/0')}
                                </div>
                            </div>
                            """, unsafe_allow_html=True)
                        else:
                            st.info(f"ℹ️ Status: {status} - {result.get('message', 'No details')}")

                        if result.get("raw_stats"):
                            st.json(result["raw_stats"])
                    else:
                        st.error("❌ Could not connect to the API")
            else:
                st.warning("⚠️ Please enter a hash value")


# =====================================================
# Tier 2: L2 - Incident Response & Mitigation
# =====================================================

def render_tier2_dashboard():
    """
    داشبورد المحلل المستوى الثاني
    الاستجابة للحوادث والتخفيف - عزل واستعادة الشبكة
    """
    analyst_name = st.session_state.get("analyst_name", "Analyst")

    st.markdown(f"""
    <div class="glass-panel">
        <h3>⚡ Tier 2: Incident Response & Mitigation</h3>
        <p style="color: #8899aa;">Commander: <span style="color: #00ffcc;">{analyst_name}</span> | 
        Role: L2 - Incident Response Lead</p>
    </div>
    """, unsafe_allow_html=True)

    # === حالة الشبكة الحالية ===
    net_status = api_call("GET", "/api/network/status")

    if net_status:
        is_isolated = net_status.get("isolation_active", False)
        status_text = net_status.get("network_status", "OPERATIONAL")

        if is_isolated:
            st.markdown(f"""
            <div class="status-container status-isolated">
                <div style="font-size: 4em;">🚨</div>
                <div class="status-text-red">⚠️ NETWORK ISOLATED ⚠️</div>
                <div style="color: #cc6666; font-size: 1.1em; margin-top: 10px;">
                    All external connections have been severed
                </div>
                <div style="color: #997777; margin-top: 8px;">
                    Action by: {net_status.get('last_action_by', 'N/A')} | 
                    Last update: {net_status.get('last_update', 'N/A')[:19] if net_status.get('last_update') else 'N/A'}
                </div>
            </div>
            """, unsafe_allow_html=True)
        else:
            st.markdown(f"""
            <div class="status-container status-operational">
                <div style="font-size: 4em;">🛡️</div>
                <div class="status-text-green">✅ NETWORK OPERATIONAL</div>
                <div style="color: #66cc88; font-size: 1.1em; margin-top: 10px;">
                    All systems are running normally
                </div>
                <div style="color: #77aa88; margin-top: 8px;">
                    Status verified at: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC
                </div>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.warning("⚠️ Cannot retrieve network status")

    st.markdown("<br>", unsafe_allow_html=True)

    # === أزرار التحكم بالشبكة ===
    st.markdown("""
    <div class="glass-panel">
        <h3>🎛️ Network Control Panel</h3>
        <p style="color: #667788;">Execute critical network operations. All actions are logged and audited.</p>
    </div>
    """, unsafe_allow_html=True)

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("""
        <div style="background: rgba(255,0,0,0.05); border: 2px solid rgba(255,0,0,0.3);
                    border-radius: 16px; padding: 25px; text-align: center; margin: 10px 0;">
            <div style="font-size: 2.5em;">🚨</div>
            <div style="color: #ff3232; font-size: 1.3em; font-weight: 800; margin: 10px 0;">
                ISOLATE NETWORK
            </div>
            <div style="color: #997777; font-size: 0.85em;">
                Immediately sever all external connections and quarantine the network.
                This action will block all inbound/outbound traffic.
            </div>
        </div>
        """, unsafe_allow_html=True)

        isolate_reason = st.text_input("Isolation Reason", placeholder="e.g., Active ransomware detected", key="isolate_reason")

        if st.button("🚨 ISOLATE NETWORK NOW", use_container_width=True, key="isolate_btn"):
            if isolate_reason:
                with st.spinner("🚨 Isolating network..."):
                    result = api_call("POST", "/api/network/action", {
                        "action": "ISOLATE",
                        "analyst_name": analyst_name,
                        "reason": isolate_reason
                    })
                    if result:
                        st.error("🚨 NETWORK HAS BEEN ISOLATED!")
                        st.rerun()
                    else:
                        st.error("❌ Failed to isolate network")
            else:
                st.warning("⚠️ Please provide a reason for isolation")

    with col2:
        st.markdown("""
        <div style="background: rgba(0,255,100,0.05); border: 2px solid rgba(0,255,100,0.3);
                    border-radius: 16px; padding: 25px; text-align: center; margin: 10px 0;">
            <div style="font-size: 2.5em;">✅</div>
            <div style="color: #00ff64; font-size: 1.3em; font-weight: 800; margin: 10px 0;">
                RESTORE NETWORK
            </div>
            <div style="color: #77aa88; font-size: 0.85em;">
                Restore all network connections and resume normal operations.
                Ensure all threats have been neutralized before proceeding.
            </div>
        </div>
        """, unsafe_allow_html=True)

        restore_reason = st.text_input("Restore Reason", placeholder="e.g., Threat neutralized, all clear", key="restore_reason")

        if st.button("✅ RESTORE NETWORK", use_container_width=True, key="restore_btn"):
            if restore_reason:
                with st.spinner("✅ Restoring network..."):
                    result = api_call("POST", "/api/network/action", {
                        "action": "RESTORE",
                        "analyst_name": analyst_name,
                        "reason": restore_reason
                    })
                    if result:
                        st.success("✅ NETWORK HAS BEEN RESTORED!")
                        st.rerun()
                    else:
                        st.error("❌ Failed to restore network")
            else:
                st.warning("⚠️ Please provide a reason for restoration")

    # === سجل المراقبة ===
    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown("""
    <div class="glass-panel">
        <h3>📋 Audit Log Trail</h3>
    </div>
    """, unsafe_allow_html=True)

    audit_data = api_call("GET", "/api/audit-logs", params={"limit": 30})
    if audit_data and audit_data.get("audit_logs"):
        logs = audit_data["audit_logs"]
        df = pd.DataFrame(logs)
        if not df.empty:
            display_cols = ["id", "timestamp", "actor", "role", "action", "details", "status"]
            available_cols = [c for c in display_cols if c in df.columns]
            st.dataframe(df[available_cols], use_container_width=True, height=350)
    else:
        st.info("📭 No audit logs available")


# =====================================================
# Tier 3: L3 - AI Threat Intel & Mapping
# =====================================================

def render_tier3_dashboard():
    """
    داشبورد المحلل المستوى الثالث
    ذكاء اصطناعي، تحليل سلوكي، وخريطة التهديدات
    """
    analyst_name = st.session_state.get("analyst_name", "Analyst")

    st.markdown(f"""
    <div class="glass-panel">
        <h3>🧠 Tier 3: AI Threat Intelligence & Mapping</h3>
        <p style="color: #8899aa;">Intelligence Lead: <span style="color: #00ffcc;">{analyst_name}</span> | 
        Role: L3 - Threat Intelligence Analyst</p>
    </div>
    """, unsafe_allow_html=True)

    tab1, tab2, tab3 = st.tabs(["📊 AI Behavioral Analysis", "🗺️ Cyber Threat Map", "📈 Advanced Analytics"])

    # === تحليل سلوكي بالذكاء الاصطناعي ===
    with tab1:
        st.markdown("""
        <div class="glass-panel">
            <h3>🤖 Machine Learning Behavioral Analysis</h3>
            <p style="color: #667788;">Real-time system behavior monitoring with AI-driven anomaly detection.</p>
        </div>
        """, unsafe_allow_html=True)

        # بيانات محاكاة للتحليل السلوكي
        import psutil

        # جمع بيانات حقيقية من النظام
        cpu_percent = psutil.cpu_percent(interval=0.5)
        memory = psutil.virtual_memory()

        # توليد بيانات تاريخية للرسوم البيانية
        time_labels = [datetime.utcnow() - timedelta(minutes=i) for i in range(60, 0, -1)]

        # محاكاة بيانات CPU مع بعض القيم الشاذة
        np.random.seed(42)
        cpu_history = np.clip(
            np.random.normal(cpu_percent, 10, 60) + np.random.choice([0, 0, 0, 20, 40], 60),
            0, 100
        )
        cpu_history[-1] = cpu_percent

        # محاكاة بيانات الذاكرة
        mem_history = np.clip(
            np.random.normal(memory.percent, 5, 60),
            0, 100
        )
        mem_history[-1] = memory.percent

        # محاكاة درجة المخاطرة
        risk_history = np.clip(
            np.random.exponential(15, 60) + np.random.choice([0, 0, 5, 15, 30], 60),
            0, 100
        )

        # === رسم بياني CPU & Memory ===
        fig_system = make_subplots(
            rows=2, cols=2,
            subplot_titles=(
                "CPU Usage Over Time", "Memory Usage Over Time",
                "AI Risk Score Trend", "System Load Distribution"
            ),
            specs=[
                [{"type": "scatter"}, {"type": "scatter"}],
                [{"type": "scatter"}, {"type": "pie"}]
            ]
        )

        # CPU
        fig_system.add_trace(
            go.Scatter(
                x=time_labels, y=cpu_history,
                mode='lines+markers',
                name='CPU %',
                line=dict(color='#00ffcc', width=2),
                marker=dict(size=3),
                fill='tozeroy',
                fillcolor='rgba(0,255,204,0.1)'
            ),
            row=1, col=1
        )

        # Memory
        fig_system.add_trace(
            go.Scatter(
                x=time_labels, y=mem_history,
                mode='lines+markers',
                name='Memory %',
                line=dict(color='#ffd700', width=2),
                marker=dict(size=3),
                fill='tozeroy',
                fillcolor='rgba(255,215,0,0.1)'
            ),
            row=1, col=2
        )

        # Risk Score
        fig_system.add_trace(
            go.Scatter(
                x=time_labels, y=risk_history,
                mode='lines',
                name='Risk Score',
                line=dict(color='#ff3232', width=2),
                fill='tozeroy',
                fillcolor='rgba(255,50,50,0.1)'
            ),
            row=2, col=1
        )

        # خط عتبة الخطر
        fig_system.add_hline(
            y=60, line_dash="dash", line_color="rgba(255,50,50,0.5)",
            annotation_text="Risk Threshold",
            row=2, col=1
        )

        # توزيع التحميل
        fig_system.add_trace(
            go.Pie(
                labels=['CPU Active', 'CPU Idle', 'Memory Used', 'Memory Free'],
                values=[cpu_percent, 100-cpu_percent, memory.percent, 100-memory.percent],
                marker=dict(colors=['#00ffcc', '#1a1a2e', '#ffd700', '#2a2a3e']),
                textinfo='label+percent',
                hole=0.4
            ),
            row=2, col=2
        )

        fig_system.update_layout(
            height=700,
            showlegend=True,
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(13,17,23,0.8)',
            font=dict(color='#8899aa', size=11),
            title=dict(
                text="🤖 AI System Behavioral Analysis Dashboard",
                font=dict(color='#00ffcc', size=18)
            )
        )

        for i in range(1, 3):
            for j in range(1, 3):
                if not (i == 2 and j == 2):
                    fig_system.update_xaxes(gridcolor='rgba(0,255,204,0.05)', row=i, col=j)
                    fig_system.update_yaxes(gridcolor='rgba(0,255,204,0.05)', row=i, col=j)

        st.plotly_chart(fig_system, use_container_width=True)

        # === بطاقات المقاييس الحية ===
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            render_stat_card("🖥️", f"{cpu_percent}%", "CPU Usage")
        with col2:
            render_stat_card("💾", f"{memory.percent}%", "Memory Usage")
        with col3:
            current_risk = round(risk_history[-1], 1)
            card_t = "critical" if current_risk > 60 else ("warning" if current_risk > 30 else "normal")
            render_stat_card("⚠️", current_risk, "AI Risk Score", card_t)
        with col4:
            render_stat_card("📊", len(psutil.pids()), "Active Processes")

    # === خريطة التهديدات السايبرية ===
    with tab2:
        st.markdown("""
        <div class="glass-panel">
            <h3>🗺️ Global Cyber Threat Map</h3>
            <p style="color: #667788;">Live visualization of threat origins targeting UAE defense infrastructure.</p>
        </div>
        """, unsafe_allow_html=True)

        # === إنشاء الخريطة ===
        # مركز الإمارات
        uae_lat, uae_lon = 24.4539, 54.3773

        m = folium.Map(
            location=[25, 45],
            zoom_start=3,
            tiles=None,
            control_scale=True
        )

        # طبقة خريطة داكنة
        folium.TileLayer(
            tiles='https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
            attr='CartoDB Dark',
            name='Dark Theme',
            control=True
        ).add_to(m)

        # === نقطة الدفاع الإماراتية الرئيسية ===
        folium.Marker(
            location=[uae_lat, uae_lon],
            popup=folium.Popup(
                """<div style="background:#0d1117;color:#00ffcc;padding:15px;border-radius:10px;
                   border:1px solid #00ffcc;min-width:200px;text-align:center;">
                   <h3 style="color:#00ffcc;margin:0;">🇦🇪 UAE SOC HQ</h3>
                   <p style="color:#aabbcc;">Abu Dhabi Defense Hub</p>
                   <p style="color:#00ff64;">Status: ACTIVE</p>
                   <p style="color:#667788;font-size:0.8em;">by Mohammed Alzaabi</p>
                   </div>""",
                max_width=250
            ),
            icon=folium.Icon(color='green', icon='shield', prefix='fa'),
            tooltip="🇦🇪 UAE SOC Defense HQ"
        ).add_to(m)

        # دائرة دفاعية حول الإمارات
        folium.Circle(
            location=[uae_lat, uae_lon],
            radius=500000,
            color='#00ffcc',
            fill=True,
            fill_color='#00ffcc',
            fill_opacity=0.05,
            weight=2,
            dash_array='10,5',
            popup='UAE Defense Perimeter'
        ).add_to(m)

        # === مصادر التهديدات ===
        # جلب الحوادث الحقيقية من الـ API
        incidents_data = api_call("GET", "/api/incidents", params={"limit": 100})
        threat_origins = []

        if incidents_data and incidents_data.get("incidents"):
            for inc in incidents_data["incidents"]:
                if inc.get("latitude") and inc.get("longitude"):
                    threat_origins.append({
                        "lat": inc["latitude"],
                        "lon": inc["longitude"],
                        "country": inc.get("country_origin", "Unknown"),
                        "type": inc.get("incident_type", "Unknown"),
                        "severity": inc.get("severity", "MEDIUM"),
                        "risk": inc.get("risk_score", 50)
                    })

        # إضافة مصادر تهديدات افتراضية لو ما في بيانات حقيقية
        if not threat_origins:
            threat_origins = [
                {"lat": 55.7558, "lon": 37.6173, "country": "Russia", "type": "APT_ATTACK", "severity": "CRITICAL", "risk": 92},
                {"lat": 39.9042, "lon": 116.4074, "country": "China", "type": "CYBER_ESPIONAGE", "severity": "HIGH", "risk": 85},
                {"lat": 35.6892, "lon": 51.3890, "country": "Iran", "type": "DDOS", "severity": "CRITICAL", "risk": 88},
                {"lat": 39.0392, "lon": 125.7625, "country": "North Korea", "type": "RANSOMWARE", "severity": "CRITICAL", "risk": 95},
                {"lat": 44.4268, "lon": 26.1025, "country": "Romania", "type": "BRUTE_FORCE", "severity": "HIGH", "risk": 70},
                {"lat": 28.6139, "lon": 77.2090, "country": "India", "type": "MALWARE", "severity": "MEDIUM", "risk": 55},
                {"lat": -15.7975, "lon": -47.8919, "country": "Brazil", "type": "BOTNET", "severity": "HIGH", "risk": 72},
                {"lat": 21.0278, "lon": 105.8342, "country": "Vietnam", "type": "PHISHING", "severity": "MEDIUM", "risk": 60},
            ]

        # نضيف كل مصدر تهديد على الخريطة
        for threat in threat_origins:
            sev = threat["severity"]
            color_map = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "green"}
            marker_color = color_map.get(sev, "blue")
            risk = threat["risk"]

            # علامة مصدر التهديد
            folium.CircleMarker(
                location=[threat["lat"], threat["lon"]],
                radius=max(6, risk / 8),
                color=marker_color,
                fill=True,
                fill_color=marker_color,
                fill_opacity=0.7,
                weight=2,
                popup=folium.Popup(
                    f"""<div style="background:#1a1a2e;color:#e0e0e0;padding:12px;border-radius:8px;
                       border:1px solid {marker_color};min-width:180px;">
                       <h4 style="color:{marker_color};margin:0;">⚠️ {threat['country']}</h4>
                       <p>Type: {threat['type']}</p>
                       <p>Severity: {sev}</p>
                       <p>Risk: {risk}/100</p>
                       </div>""",
                    max_width=200
                ),
                tooltip=f"🎯 {threat['country']} | {threat['type']} | Risk: {risk}"
            ).add_to(m)

            # خط هجوم من المصدر إلى الإمارات
            folium.PolyLine(
                locations=[
                    [threat["lat"], threat["lon"]],
                    [uae_lat, uae_lon]
                ],
                color=marker_color,
                weight=1,
                opacity=0.4,
                dash_array='5,10',
                tooltip=f"Attack vector: {threat['country']} → UAE"
            ).add_to(m)

        # نعرض الخريطة
        st_folium(m, width=None, height=550, returned_objects=[])

        # إحصائيات مصادر التهديدات
        if threat_origins:
            col1, col2 = st.columns(2)
            with col1:
                countries = [t["country"] for t in threat_origins]
                country_counts = pd.Series(countries).value_counts()

                fig_countries = px.bar(
                    x=country_counts.index,
                    y=country_counts.values,
                    title="Threat Origins by Country",
                    labels={"x": "Country", "y": "Attack Count"},
                    color=country_counts.values,
                    color_continuous_scale=["#00ffcc", "#ffd700", "#ff8c00", "#ff3232"]
                )
                fig_countries.update_layout(
                    plot_bgcolor='rgba(0,0,0,0)',
                    paper_bgcolor='rgba(13,17,23,0.8)',
                    font=dict(color='#8899aa'),
                    title_font=dict(color='#00ffcc')
                )
                st.plotly_chart(fig_countries, use_container_width=True)

            with col2:
                severities = [t["severity"] for t in threat_origins]
                sev_counts = pd.Series(severities).value_counts()

                fig_sev = px.pie(
                    values=sev_counts.values,
                    names=sev_counts.index,
                    title="Threats by Severity Level",
                    color=sev_counts.index,
                    color_discrete_map={
                        "CRITICAL": "#ff3232",
                        "HIGH": "#ff8c00",
                        "MEDIUM": "#ffd700",
                        "LOW": "#00ff64"
                    },
                    hole=0.4
                )
                fig_sev.update_layout(
                    plot_bgcolor='rgba(0,0,0,0)',
                    paper_bgcolor='rgba(13,17,23,0.8)',
                    font=dict(color='#8899aa'),
                    title_font=dict(color='#00ffcc')
                )
                st.plotly_chart(fig_sev, use_container_width=True)

    # === تحليلات متقدمة ===
    with tab3:
        st.markdown("""
        <div class="glass-panel">
            <h3>📈 Advanced Security Analytics</h3>
        </div>
        """, unsafe_allow_html=True)

        stats = api_call("GET", "/api/stats")

        if stats:
            # رسم بياني توزيع الخطورة
            col1, col2 = st.columns(2)

            with col1:
                sev_data = stats.get("severity_breakdown", {})
                fig_sev = go.Figure(data=[
                    go.Bar(
                        x=list(sev_data.keys()),
                        y=list(sev_data.values()),
                        marker=dict(
                            color=['#ff3232', '#ff8c00', '#ffd700', '#00ff64'],
                            line=dict(color='rgba(255,255,255,0.1)', width=1)
                        ),
                        text=list(sev_data.values()),
                        textposition='auto',
                        textfont=dict(color='white', size=14, family='Arial Black')
                    )
                ])
                fig_sev.update_layout(
                    title=dict(text="Incidents by Severity", font=dict(color='#00ffcc', size=16)),
                    plot_bgcolor='rgba(0,0,0,0)',
                    paper_bgcolor='rgba(13,17,23,0.8)',
                    font=dict(color='#8899aa'),
                    xaxis=dict(gridcolor='rgba(0,255,204,0.05)'),
                    yaxis=dict(gridcolor='rgba(0,255,204,0.05)'),
                    height=400
                )
                st.plotly_chart(fig_sev, use_container_width=True)

            with col2:
                class_data = stats.get("classification_breakdown", {})
                if sum(class_data.values()) > 0:
                    fig_class = go.Figure(data=[
                        go.Pie(
                            labels=list(class_data.keys()),
                            values=list(class_data.values()),
                            marker=dict(
                                colors=['#ff3232', '#ffd700', '#00ffcc'],
                                line=dict(color='rgba(0,0,0,0.3)', width=2)
                            ),
                            hole=0.5,
                            textinfo='label+value+percent',
                            textfont=dict(color='white', size=12)
                        )
                    ])
                    fig_class.update_layout(
                        title=dict(text="Classification Results", font=dict(color='#00ffcc', size=16)),
                        plot_bgcolor='rgba(0,0,0,0)',
                        paper_bgcolor='rgba(13,17,23,0.8)',
                        font=dict(color='#8899aa'),
                        height=400
                    )
                    st.plotly_chart(fig_class, use_container_width=True)
                else:
                    st.info("📭 No classified incidents yet")

            # MITRE ATT&CK Heatmap Simulation
            st.markdown("""
            <div class="glass-panel">
                <h3>🗺️ MITRE ATT&CK Coverage Heatmap</h3>
            </div>
            """, unsafe_allow_html=True)

            mitre_tactics = [
                "Reconnaissance", "Resource Development", "Initial Access",
                "Execution", "Persistence", "Privilege Escalation",
                "Defense Evasion", "Credential Access", "Discovery",
                "Lateral Movement", "Collection", "C2", "Exfiltration", "Impact"
            ]

            # بيانات محاكاة الـ MITRE
            np.random.seed(int(time.time()) % 100)
            mitre_coverage = np.random.randint(0, 30, len(mitre_tactics))
            mitre_detected = np.random.randint(0, mitre_coverage + 1)

            fig_mitre = go.Figure()

            fig_mitre.add_trace(go.Bar(
                name='Total Techniques',
                x=mitre_tactics,
                y=mitre_coverage,
                marker_color='rgba(0,255,204,0.3)',
                marker_line=dict(color='#00ffcc', width=1)
            ))

            fig_mitre.add_trace(go.Bar(
                name='Detected',
                x=mitre_tactics,
                y=mitre_detected,
                marker_color='rgba(255,50,50,0.6)',
                marker_line=dict(color='#ff3232', width=1)
            ))

            fig_mitre.update_layout(
                barmode='overlay',
                title=dict(text="MITRE ATT&CK Framework Coverage", font=dict(color='#00ffcc', size=16)),
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(13,17,23,0.8)',
                font=dict(color='#8899aa'),
                xaxis=dict(tickangle=45, gridcolor='rgba(0,255,204,0.05)'),
                yaxis=dict(gridcolor='rgba(0,255,204,0.05)', title='Techniques'),
                legend=dict(font=dict(color='#aabbcc')),
                height=450
            )
            st.plotly_chart(fig_mitre, use_container_width=True)

        else:
            st.warning("⚠️ Cannot connect to API for analytics data")


# =====================================================
# Red Team / Hacker Panel
# =====================================================

def render_redteam_dashboard():
    """
    لوحة الهاكر / فريق الريد تيم
    محاكاة هجمات واختبار اختراق
    """
    st.markdown("""
    <div class="hacker-console">
        <div class="hacker-title">💀 RED TEAM ADVERSARY CONSOLE 💀</div>
        <p style="color: #cc6666; text-align: center; font-size: 0.9em;">
            Authorized Penetration Testing Interface | All activities are monitored and logged
        </p>
    </div>
    """, unsafe_allow_html=True)

    tab1, tab2 = st.tabs(["🎯 Manual Attack Injection", "🌊 Automated Noise Stream"])

    # === حقن هجمات يدوية ===
    with tab1:
        st.markdown("""
        <div class="glass-panel" style="border-color: rgba(255,0,0,0.3);">
            <h3 style="color: #ff3232;">🎯 Manual Attack Injection Panel</h3>
            <p style="color: #997777;">Select an attack type and configure parameters to test SOC detection capabilities.</p>
        </div>
        """, unsafe_allow_html=True)

        col1, col2 = st.columns(2)

        with col1:
            attack_type = st.selectbox(
                "💀 Attack Type",
                ["RANSOMWARE", "BRUTE_FORCE", "DDOS", "MALWARE", "WEBSHELL"],
                key="attack_type"
            )

            intensity = st.selectbox(
                "⚡ Attack Intensity",
                ["LOW", "MEDIUM", "HIGH", "EXTREME"],
                index=1,
                key="attack_intensity"
            )

        with col2:
            custom_payload = st.text_area(
                "📦 Custom Payload (Optional)",
                placeholder="Enter custom malware signature or attack payload...\ne.g., reverse_shell connect 185.220.101.42:4444",
                height=100,
                key="custom_payload"
            )

            target = st.text_input(
                "🎯 Target",
                value="UAE_SOC_NETWORK",
                key="attack_target"
            )

        # معلومات الهجمة
        attack_info = {
            "RANSOMWARE": {
                "icon": "🔒", "desc": "Simulates file encryption activity with CryptoLocker variant",
                "color": "#ff3232"
            },
            "BRUTE_FORCE": {
                "icon": "🔓", "desc": "Simulates credential stuffing and password spray attacks",
                "color": "#ff8c00"
            },
            "DDOS": {
                "icon": "🌊", "desc": "Simulates volumetric DDoS with SYN flood and UDP amplification",
                "color": "#ff3232"
            },
            "MALWARE": {
                "icon": "🦠", "desc": "Simulates malicious binary execution and C2 communication",
                "color": "#ff8c00"
            },
            "WEBSHELL": {
                "icon": "🕸️", "desc": "Simulates web shell upload and remote code execution",
                "color": "#ff3232"
            }
        }

        info = attack_info.get(attack_type, {})
        st.markdown(f"""
        <div style="background: rgba(255,0,0,0.05); border-left: 4px solid {info.get('color', '#ff3232')};
                    padding: 15px; border-radius: 0 10px 10px 0; margin: 15px 0;">
            <span style="font-size: 1.5em;">{info.get('icon', '💀')}</span>
            <span style="color: {info.get('color', '#ff3232')}; font-weight: 700;"> {attack_type}</span>
            <p style="color: #997777; margin: 5px 0 0 0;">{info.get('desc', '')}</p>
        </div>
        """, unsafe_allow_html=True)

        if st.button("🚀 LAUNCH ATTACK", use_container_width=True, key="launch_attack"):
            with st.spinner(f"💀 Injecting {attack_type} attack..."):
                result = api_call("POST", "/api/redteam/inject", {
                    "attack_type": attack_type,
                    "intensity": intensity,
                    "custom_payload": custom_payload or None,
                    "target": target
                })
                if result:
                    st.markdown(f"""
                    <div style="background: rgba(255,0,0,0.1); border: 2px solid rgba(255,0,0,0.4);
                                border-radius: 15px; padding: 25px; text-align: center; margin: 15px 0;">
                        <div style="font-size: 3em;">💀</div>
                        <div style="color: #ff3232; font-size: 1.5em; font-weight: 800; margin: 10px 0;">
                            ATTACK INJECTED SUCCESSFULLY
                        </div>
                        <div style="color: #cc6666;">
                            Type: {result.get('attack_type', 'N/A')} | 
                            Severity: {result.get('severity', 'N/A')} | 
                            Risk: {result.get('risk_score', 0)}/100
                        </div>
                        <div style="color: #997777; margin-top: 8px;">
                            Incident ID: #{result.get('incident_id', 'N/A')}
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    st.error("❌ Failed to inject attack. Make sure app.py is running.")

    # === بث ضوضائي تلقائي ===
    with tab2:
        st.markdown("""
        <div class="glass-panel" style="border-color: rgba(255,0,0,0.3);">
            <h3 style="color: #ff3232;">🌊 Automated Noise Stream</h3>
            <p style="color: #997777;">Launch a continuous stream of randomized attacks to stress-test the SOC.</p>
        </div>
        """, unsafe_allow_html=True)

        duration = st.slider(
            "⏱️ Duration (seconds)",
            min_value=5,
            max_value=120,
            value=30,
            step=5,
            key="noise_duration"
        )

        estimated_attacks = min(duration // 3, 20)
        st.markdown(f"""
        <div style="background: rgba(255,165,0,0.05); border: 1px solid rgba(255,165,0,0.3);
                    border-radius: 10px; padding: 15px; text-align: center; margin: 15px 0;">
            <span style="color: #ffa500;">⚡ Estimated attacks: <strong>{estimated_attacks}</strong></span>
            <span style="color: #997777;"> | Duration: {duration}s</span>
        </div>
        """, unsafe_allow_html=True)

        if st.button("🌊 START NOISE STREAM", use_container_width=True, key="noise_btn"):
            with st.spinner(f"🌊 Generating noise stream for {duration}s..."):
                progress_bar = st.progress(0)
                status_text = st.empty()

                # حقن الهجمات واحدة واحدة مع تحديث التقدم
                attack_types = ["RANSOMWARE", "BRUTE_FORCE", "DDOS", "MALWARE", "WEBSHELL"]
                intensities = ["LOW", "MEDIUM", "HIGH", "EXTREME"]
                injected = 0

                for i in range(estimated_attacks):
                    at = random.choice(attack_types)
                    result = api_call("POST", "/api/redteam/inject", {
                        "attack_type": at,
                        "intensity": random.choice(intensities),
                        "custom_payload": f"NoiseStream_{i+1}_{random.randint(1000,9999)}",
                        "target": "UAE_SOC_STRESS_TEST"
                    })
                    if result:
                        injected += 1

                    progress = (i + 1) / estimated_attacks
                    progress_bar.progress(progress)
                    status_text.markdown(
                        f"<span style='color:#ff3232;'>💀 Attack {i+1}/{estimated_attacks}: "
                        f"{at} injected</span>",
                        unsafe_allow_html=True
                    )
                    time.sleep(0.5)

                st.markdown(f"""
                <div style="background: rgba(255,0,0,0.1); border: 2px solid rgba(255,0,0,0.4);
                            border-radius: 15px; padding: 25px; text-align: center; margin: 15px 0;">
                    <div style="font-size: 3em;">🌊</div>
                    <div style="color: #ff3232; font-size: 1.5em; font-weight: 800; margin: 10px 0;">
                        NOISE STREAM COMPLETE
                    </div>
                    <div style="color: #cc6666; font-size: 1.2em;">
                        {injected} attacks successfully injected
                    </div>
                </div>
                """, unsafe_allow_html=True)

        # === عرض آخر الحوادث المحقونة ===
        st.markdown("""
        <div class="glass-panel" style="border-color: rgba(255,0,0,0.2);">
            <h3 style="color: #ff6666;">📋 Recent Injected Attacks</h3>
        </div>
        """, unsafe_allow_html=True)

        incidents = api_call("GET", "/api/incidents", params={"limit": 10})
        if incidents and incidents.get("incidents"):
            for inc in incidents["incidents"][:10]:
                sev = inc.get("severity", "LOW")
                emoji = get_severity_emoji(sev)
                color = get_severity_color(sev)

                st.markdown(f"""
                <div style="background: rgba(0,0,0,0.3); border-left: 3px solid {color};
                            padding: 10px 15px; border-radius: 0 8px 8px 0; margin: 5px 0;">
                    {emoji} <strong style="color:{color};">#{inc.get('id',0)}</strong> | 
                    <span style="color:#e0e0e0;">{inc.get('incident_type','N/A')}</span> | 
                    <span style="color:{color};">{sev}</span> | 
                    Risk: {inc.get('risk_score',0)} | 
                    <span style="color:#667788;">{inc.get('timestamp','')[:19]}</span>
                </div>
                """, unsafe_allow_html=True)


# =====================================================
# Main Application - التطبيق الرئيسي
# =====================================================

def main():
    """
    الدالة الرئيسية للداشبورد
    هني كل شي يبدأ ويتوزع حسب الدور
    """
    # === تهيئة حالة الجلسة ===
    if "logged_in" not in st.session_state:
        st.session_state["logged_in"] = False

    # === رسم الشريط الجانبي ===
    user_type, tier = render_sidebar()

    # === الهيدر الرئيسي ===
    render_main_header()

    # === المحتوى حسب الدور ===
    if not st.session_state.get("logged_in"):
        # صفحة الترحيب
        st.markdown("""
        <div style="text-align: center; padding: 60px 20px;">
            <div style="font-size: 5em; margin-bottom: 20px;">🛡️</div>
            <h2 style="color: #00ffcc; font-size: 2em; text-shadow: 0 0 20px rgba(0,255,204,0.3);">
                Welcome to UAE SOC Defense
            </h2>
            <p style="color: #667788; font-size: 1.1em; max-width: 600px; margin: 20px auto;">
                Unified Security Operations Center for protecting UAE critical digital infrastructure.
                Please login from the sidebar to access your designated tier.
            </p>
            <div style="margin-top: 30px; color: #334455;">
                <p>🔐 SOC Analysts: Select your tier and enter your name</p>
                <p>💀 Red Team: Use authorized credentials to access adversary console</p>
            </div>
            <div style="margin-top: 40px; color: #223344; font-size: 0.85em;">
                🇦🇪 Developed by Mohammed Alzaabi | UAE SOC Defense v3.0
            </div>
        </div>
        """, unsafe_allow_html=True)

        # الإحصائيات العامة حتى بدون دخول
        stats = api_call("GET", "/api/stats")
        if stats:
            st.markdown("---")
            st.markdown("""
            <div style="text-align: center; margin-bottom: 20px;">
                <span style="color: #00ffcc; font-size: 1.2em; font-weight: 700;">📊 System Overview</span>
            </div>
            """, unsafe_allow_html=True)

            col1, col2, col3, col4 = st.columns(4)
            with col1:
                render_stat_card("🚨", stats.get("total_incidents", 0), "Incidents")
            with col2:
                net_text = "🔴 ISOLATED" if stats.get("network_isolated") else "🟢 ONLINE"
                render_stat_card("🌐", net_text, "Network")
            with col3:
                render_stat_card("📁", stats.get("total_fim_alerts", 0), "FIM Alerts")
            with col4:
                render_stat_card("📋", stats.get("total_audit_logs", 0), "Audit Logs")

    elif user_type == "analyst":
        # === وضع المحللين ===
        if "Tier 1" in tier:
            render_tier1_dashboard()
        elif "Tier 2" in tier:
            render_tier2_dashboard()
        elif "Tier 3" in tier:
            render_tier3_dashboard()
        else:
            st.warning("⚠️ Unknown tier selected")

    elif user_type == "redteam":
        # === وضع الريد تيم ===
        render_redteam_dashboard()

    # === الفوتر ===
    render_footer()


# === نقطة البداية ===
if __name__ == "__main__":
    main()
