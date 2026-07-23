"""
=====================================================
🇦🇪 UAE SOC Defense - FastAPI Backend Server
المطور: محمد الزعابي
=====================================================
هالملف هو السيرفر الأساسي حق مركز العمليات الأمنية
يتعامل مع قاعدة البيانات، التنبيهات، والبوتات
=====================================================
"""

# === استيراد المكتبات الأساسية - يالله بسم الله نبدأ ===
import os
import json
import hashlib
import asyncio
import logging
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from contextlib import asynccontextmanager
from enum import Enum

# === مكتبات FastAPI والسيرفر ===
from fastapi import FastAPI, HTTPException, Request, BackgroundTasks, Query, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# === مكتبات قاعدة البيانات ===
from sqlalchemy import (
    create_engine, Column, Integer, String, Float,
    DateTime, Text, Boolean, Enum as SQLEnum
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session

# === مكتبات خارجية ===
import httpx
from dotenv import load_dotenv

# === تحميل إعدادات البيئة ===
# نحمّل المتغيرات من ملف .env عشان نستخدمها في الكود
load_dotenv()

# === إعداد اللوقر - عشان نتابع كل شي يصير ===
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | 🇦🇪 UAE SOC | %(levelname)s | %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger("UAE_SOC_Defense")

# =====================================================
# إعدادات التيليقرام - البوتين حقونا
# =====================================================
# بوت التنبيهات الأمنية - يرسل تحذيرات الهجمات
ALERT_BOT_TOKEN = os.getenv("TELEGRAM_ALERT_BOT_TOKEN", "8877986331:AAE9Oh_RRkLn3RL446DQMBJMA_ePfPusWf8")
ALERT_CHAT_ID = os.getenv("TELEGRAM_ALERT_CHAT_ID", "5333537072")

# بوت سجلات المراقبة - يسجل كل حركة في النظام
AUDIT_BOT_TOKEN = os.getenv("TELEGRAM_AUDIT_BOT_TOKEN", "8731930558:AAEuyBIY-sSrq7cXEcF_KoLJrWnqY-69xb8")
AUDIT_CHAT_ID = os.getenv("TELEGRAM_AUDIT_CHAT_ID", "5333537072")

# مفتاح فايروس توتال
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "ca09463caac364882302cd90357a14217a99c1d6d5d5f46f22a5fa6316f9e221")

# =====================================================
# إعداد قاعدة البيانات SQLite مع SQLAlchemy
# هني نسوي الجداول والاتصال بالقاعدة
# =====================================================
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./uae_soc.db")
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},  # عشان SQLite يشتغل مع عدة threads
    echo=False
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# =====================================================
# نماذج قاعدة البيانات - الجداول الأساسية
# =====================================================

class IncidentModel(Base):
    """
    جدول الحوادث الأمنية
    كل حادثة أمنية نسجلها هني مع كل تفاصيلها
    """
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    incident_type = Column(String(100), nullable=False)      # نوع الهجمة
    severity = Column(String(20), nullable=False)              # مستوى الخطورة
    source_ip = Column(String(50), nullable=True)              # عنوان IP المصدر
    target_ip = Column(String(50), nullable=True)              # عنوان IP الهدف
    description = Column(Text, nullable=False)                 # وصف الحادثة
    raw_data = Column(Text, nullable=True)                     # البيانات الخام
    status = Column(String(30), default="OPEN")                # حالة الحادثة
    classification = Column(String(30), nullable=True)         # تصنيف المحلل
    classified_by = Column(String(100), nullable=True)         # من صنّفها
    risk_score = Column(Float, default=0.0)                    # درجة المخاطرة
    mitre_tactic = Column(String(100), nullable=True)          # تكتيك MITRE
    mitre_technique = Column(String(100), nullable=True)       # تقنية MITRE
    country_origin = Column(String(50), nullable=True)         # بلد المصدر
    latitude = Column(Float, nullable=True)                    # خط العرض
    longitude = Column(Float, nullable=True)                   # خط الطول
    file_hash = Column(String(256), nullable=True)             # هاش الملف
    vt_score = Column(String(50), nullable=True)               # نتيجة فايروس توتال
    yara_match = Column(String(200), nullable=True)            # تطابق قواعد YARA


class AuditLogModel(Base):
    """
    جدول سجلات المراقبة
    نسجل كل عملية يسويها أي شخص في النظام
    """
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    actor = Column(String(100), nullable=False)         # من سوى العملية
    role = Column(String(50), nullable=False)            # دوره في النظام
    action = Column(String(200), nullable=False)         # شو سوى
    details = Column(Text, nullable=True)                # تفاصيل إضافية
    ip_address = Column(String(50), nullable=True)       # عنوان IP
    status = Column(String(30), default="SUCCESS")       # نتيجة العملية


class FIMAlertModel(Base):
    """
    جدول تنبيهات مراقبة سلامة الملفات
    كل تغيير يصير على الملفات نسجله هني
    """
    __tablename__ = "fim_alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    event_type = Column(String(30), nullable=False)      # نوع الحدث (إنشاء/تعديل/حذف)
    file_path = Column(String(500), nullable=False)      # مسار الملف
    file_hash = Column(String(256), nullable=True)       # هاش الملف
    file_size = Column(Integer, nullable=True)           # حجم الملف
    risk_score = Column(Float, default=0.0)              # درجة المخاطرة
    yara_match = Column(String(200), nullable=True)      # تطابق YARA
    vt_result = Column(Text, nullable=True)              # نتيجة فايروس توتال
    status = Column(String(30), default="PENDING")       # حالة التنبيه


class SystemStatusModel(Base):
    """
    جدول حالة النظام
    نتابع حالة الشبكة والأنظمة بشكل مستمر
    """
    __tablename__ = "system_status"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    network_status = Column(String(30), default="OPERATIONAL")   # حالة الشبكة
    isolation_active = Column(Boolean, default=False)             # هل الشبكة معزولة
    action_by = Column(String(100), nullable=True)                # من سوى الإجراء
    notes = Column(Text, nullable=True)                           # ملاحظات


# === إنشاء كل الجداول في قاعدة البيانات ===
# هالسطر يسوي كل الجداول اللي عرّفناها فوق
Base.metadata.create_all(bind=engine)
logger.info("🇦🇪 تم إنشاء قاعدة البيانات والجداول بنجاح - الحمد لله")


# =====================================================
# نماذج Pydantic - للتحقق من البيانات الداخلة
# =====================================================

class IncidentCreate(BaseModel):
    """نموذج إنشاء حادثة يديدة"""
    incident_type: str = Field(..., description="نوع الهجمة أو الحادثة")
    severity: str = Field(..., description="مستوى الخطورة: LOW/MEDIUM/HIGH/CRITICAL")
    source_ip: Optional[str] = Field(None, description="عنوان IP المصدر")
    target_ip: Optional[str] = Field(None, description="عنوان IP الهدف")
    description: str = Field(..., description="وصف الحادثة")
    raw_data: Optional[str] = None
    risk_score: float = Field(0.0, ge=0.0, le=100.0)
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    country_origin: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    file_hash: Optional[str] = None
    vt_score: Optional[str] = None
    yara_match: Optional[str] = None


class IncidentClassify(BaseModel):
    """نموذج تصنيف الحادثة من المحلل"""
    classification: str = Field(..., description="التصنيف: TRUE_POSITIVE/FALSE_POSITIVE/NEGATIVE")
    classified_by: str = Field(..., description="اسم المحلل")


class AuditLogCreate(BaseModel):
    """نموذج إنشاء سجل مراقبة"""
    actor: str
    role: str
    action: str
    details: Optional[str] = None
    ip_address: Optional[str] = None


class FIMAlertCreate(BaseModel):
    """نموذج تنبيه مراقبة الملفات"""
    event_type: str
    file_path: str
    file_hash: Optional[str] = None
    file_size: Optional[int] = None
    risk_score: float = 0.0
    yara_match: Optional[str] = None
    vt_result: Optional[str] = None


class NetworkAction(BaseModel):
    """نموذج إجراء على الشبكة"""
    action: str = Field(..., description="ISOLATE أو RESTORE")
    analyst_name: str
    reason: Optional[str] = None


class AttackInjection(BaseModel):
    """نموذج حقن هجمة من الريد تيم"""
    attack_type: str
    intensity: str = "MEDIUM"
    custom_payload: Optional[str] = None
    target: Optional[str] = "UAE_SOC_NETWORK"


# =====================================================
# دالة مساعدة للتيليقرام
# =====================================================

async def send_telegram_message(
    bot_token: str,
    chat_id: str,
    message: str,
    reply_markup: Optional[dict] = None
) -> bool:
    """
    نرسل رسالة عبر تيليقرام
    هالدالة تتعامل مع كلا البوتين - التنبيهات والمراقبة
    """
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True
    }

    if reply_markup:
        payload["reply_markup"] = json.dumps(reply_markup)

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(url, json=payload)
            if response.status_code == 200:
                logger.info("✅ تم إرسال الرسالة عبر تيليقرام بنجاح - تمام")
                return True
            else:
                logger.error(f"❌ فشل إرسال الرسالة: {response.text}")
                return False
    except Exception as e:
        logger.error(f"❌ خطأ في الاتصال بتيليقرام: {str(e)}")
        return False


async def send_alert_with_actions(incident_data: dict) -> bool:
    """
    نرسل تنبيه أمني مع أزرار تفاعلية للمحلل
    الأزرار: عزل الشبكة فوراً أو استعادة الشبكة
    """
    # تنسيق الرسالة بشكل احترافي
    severity_emoji = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢"
    }

    sev = incident_data.get("severity", "MEDIUM")
    emoji = severity_emoji.get(sev, "⚪")

    message = f"""
{emoji} <b>⚠️ UAE SOC DEFENSE ALERT ⚠️</b> {emoji}
━━━━━━━━━━━━━━━━━━━━━
🇦🇪 <b>مركز العمليات الأمنية الإماراتي</b>
━━━━━━━━━━━━━━━━━━━━━

📋 <b>النوع:</b> {incident_data.get('incident_type', 'N/A')}
⚡ <b>الخطورة:</b> {sev}
🎯 <b>المخاطرة:</b> {incident_data.get('risk_score', 0)}/100

🌐 <b>المصدر:</b> {incident_data.get('source_ip', 'Unknown')}
🎯 <b>الهدف:</b> {incident_data.get('target_ip', 'UAE Network')}

📝 <b>الوصف:</b>
{incident_data.get('description', 'No description')}

🔍 <b>YARA:</b> {incident_data.get('yara_match', 'None')}
🛡️ <b>VT Score:</b> {incident_data.get('vt_score', 'N/A')}

🕐 <b>الوقت:</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC
━━━━━━━━━━━━━━━━━━━━━
<i>by Mohammed Alzaabi 🇦🇪</i>
"""

    # أزرار تفاعلية للمحلل
    # لما يضغط المحلل على أي زر، يتفعّل الإجراء تلقائياً
    reply_markup = {
        "inline_keyboard": [
            [
                {
                    "text": "🚨 عزل الشبكة فوراً",
                    "callback_data": f"isolate_{incident_data.get('id', 0)}"
                },
                {
                    "text": "✅ استعادة الشبكة",
                    "callback_data": f"restore_{incident_data.get('id', 0)}"
                }
            ],
            [
                {
                    "text": "📊 عرض التفاصيل",
                    "callback_data": f"details_{incident_data.get('id', 0)}"
                }
            ]
        ]
    }

    return await send_telegram_message(
        ALERT_BOT_TOKEN,
        ALERT_CHAT_ID,
        message,
        reply_markup
    )


async def send_audit_log(audit_data: dict) -> bool:
    """
    نرسل سجل المراقبة عبر البوت الثاني
    كل دخول أو إجراء ينسجل هني
    """
    message = f"""
📋 <b>UAE SOC - سجل المراقبة</b>
━━━━━━━━━━━━━━━━━━━━━
🇦🇪 <b>Audit Log Entry</b>
━━━━━━━━━━━━━━━━━━━━━

👤 <b>المستخدم:</b> {audit_data.get('actor', 'Unknown')}
🏷️ <b>الدور:</b> {audit_data.get('role', 'N/A')}
⚡ <b>الإجراء:</b> {audit_data.get('action', 'N/A')}

📝 <b>التفاصيل:</b>
{audit_data.get('details', 'No details')}

🌐 <b>IP:</b> {audit_data.get('ip_address', 'N/A')}
📊 <b>النتيجة:</b> {audit_data.get('status', 'SUCCESS')}

🕐 <b>الوقت:</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC
━━━━━━━━━━━━━━━━━━━━━
<i>UAE SOC Defense by Mohammed Alzaabi 🇦🇪</i>
"""

    return await send_telegram_message(
        AUDIT_BOT_TOKEN,
        AUDIT_CHAT_ID,
        message
    )


# =====================================================
# دالة مساعدة لقاعدة البيانات
# =====================================================

def get_db():
    """نسوي اتصال يديد بقاعدة البيانات ونسكره بعد ما نخلص"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# =====================================================
# إعداد تطبيق FastAPI الأساسي
# هذا قلب النظام - كل الطلبات تمر من هني
# =====================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    دورة حياة التطبيق
    عند التشغيل نسوي الإعدادات الأولية
    """
    logger.info("🇦🇪 ═══════════════════════════════════════")
    logger.info("🇦🇪  UAE SOC Defense System - بدأ التشغيل")
    logger.info("🇦🇪  المطور: محمد الزعابي")
    logger.info("🇦🇪 ═══════════════════════════════════════")

    # نسوي المجلد المراقب لو ما كان موجود
    os.makedirs("./monitored_files", exist_ok=True)

    # نرسل رسالة على التيليقرام إن النظام شغّال
    await send_audit_log({
        "actor": "SYSTEM",
        "role": "SOC_ENGINE",
        "action": "🟢 SYSTEM STARTUP",
        "details": "UAE SOC Defense System started successfully - النظام شغّال الحمد لله",
        "status": "SUCCESS"
    })

    # نسوي حالة أولية للنظام
    db = SessionLocal()
    try:
        existing = db.query(SystemStatusModel).first()
        if not existing:
            initial_status = SystemStatusModel(
                network_status="OPERATIONAL",
                isolation_active=False,
                action_by="SYSTEM",
                notes="Initial system startup"
            )
            db.add(initial_status)
            db.commit()
    finally:
        db.close()

    yield

    logger.info("🇦🇪 النظام يقفل - الله يحفظ الإمارات")


# === إنشاء تطبيق FastAPI ===
app = FastAPI(
    title="🇦🇪 UAE SOC Defense API",
    description="مركز العمليات الأمنية الإماراتي - by Mohammed Alzaabi",
    version="3.0.0",
    lifespan=lifespan
)

# === إعدادات CORS عشان الداشبورد يقدر يتكلم مع السيرفر ===
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =====================================================
# === API ENDPOINTS - نقاط الوصول الأساسية ===
# =====================================================

@app.get("/", tags=["الرئيسية"])
async def root():
    """الصفحة الرئيسية - نعرض معلومات النظام"""
    return {
        "system": "🇦🇪 UAE SOC Defense",
        "developer": "Mohammed Alzaabi",
        "version": "3.0.0",
        "status": "OPERATIONAL",
        "message": "مركز العمليات الأمنية الإماراتي جاهز للعمل",
        "endpoints": {
            "incidents": "/api/incidents",
            "audit_logs": "/api/audit-logs",
            "fim_alerts": "/api/fim-alerts",
            "network_status": "/api/network/status",
            "stats": "/api/stats"
        }
    }


@app.get("/api/health", tags=["صحة النظام"])
async def health_check():
    """فحص صحة النظام - نتأكد إن كل شي شغّال"""
    db = SessionLocal()
    try:
        incident_count = db.query(IncidentModel).count()
        audit_count = db.query(AuditLogModel).count()
        fim_count = db.query(FIMAlertModel).count()

        return {
            "status": "HEALTHY",
            "timestamp": datetime.utcnow().isoformat(),
            "database": "CONNECTED",
            "incidents_total": incident_count,
            "audit_logs_total": audit_count,
            "fim_alerts_total": fim_count,
            "developer": "Mohammed Alzaabi 🇦🇪"
        }
    finally:
        db.close()


# =====================================================
# === INCIDENT ENDPOINTS - إدارة الحوادث الأمنية ===
# =====================================================

@app.post("/api/incidents", tags=["الحوادث الأمنية"])
async def create_incident(
    incident: IncidentCreate,
    background_tasks: BackgroundTasks
):
    """
    إنشاء حادثة أمنية يديدة
    تنرسل تلقائياً كتنبيه على تيليقرام مع أزرار تفاعلية
    """
    db = SessionLocal()
    try:
        # نسوي الحادثة في قاعدة البيانات
        db_incident = IncidentModel(
            incident_type=incident.incident_type,
            severity=incident.severity,
            source_ip=incident.source_ip,
            target_ip=incident.target_ip,
            description=incident.description,
            raw_data=incident.raw_data,
            risk_score=incident.risk_score,
            mitre_tactic=incident.mitre_tactic,
            mitre_technique=incident.mitre_technique,
            country_origin=incident.country_origin,
            latitude=incident.latitude,
            longitude=incident.longitude,
            file_hash=incident.file_hash,
            vt_score=incident.vt_score,
            yara_match=incident.yara_match,
            status="OPEN",
            timestamp=datetime.utcnow()
        )
        db.add(db_incident)
        db.commit()
        db.refresh(db_incident)

        logger.info(f"🚨 حادثة يديدة #{db_incident.id}: {incident.incident_type} - {incident.severity}")

        # نرسل التنبيه على تيليقرام في الخلفية عشان ما نأخر الرد
        alert_data = {
            "id": db_incident.id,
            "incident_type": incident.incident_type,
            "severity": incident.severity,
            "source_ip": incident.source_ip,
            "target_ip": incident.target_ip,
            "description": incident.description,
            "risk_score": incident.risk_score,
            "yara_match": incident.yara_match,
            "vt_score": incident.vt_score
        }
        background_tasks.add_task(send_alert_with_actions, alert_data)

        return {
            "status": "created",
            "incident_id": db_incident.id,
            "severity": incident.severity,
            "message": f"تم تسجيل الحادثة #{db_incident.id} بنجاح 🇦🇪"
        }
    finally:
        db.close()


@app.get("/api/incidents", tags=["الحوادث الأمنية"])
async def get_incidents(
    limit: int = Query(100, ge=1, le=1000),
    severity: Optional[str] = None,
    status: Optional[str] = None
):
    """
    جلب كل الحوادث الأمنية
    تقدر تفلتر حسب الخطورة أو الحالة
    """
    db = SessionLocal()
    try:
        query = db.query(IncidentModel)

        if severity:
            query = query.filter(IncidentModel.severity == severity.upper())
        if status:
            query = query.filter(IncidentModel.status == status.upper())

        incidents = query.order_by(IncidentModel.timestamp.desc()).limit(limit).all()

        result = []
        for inc in incidents:
            result.append({
                "id": inc.id,
                "timestamp": inc.timestamp.isoformat() if inc.timestamp else None,
                "incident_type": inc.incident_type,
                "severity": inc.severity,
                "source_ip": inc.source_ip,
                "target_ip": inc.target_ip,
                "description": inc.description,
                "status": inc.status,
                "classification": inc.classification,
                "classified_by": inc.classified_by,
                "risk_score": inc.risk_score,
                "mitre_tactic": inc.mitre_tactic,
                "mitre_technique": inc.mitre_technique,
                "country_origin": inc.country_origin,
                "latitude": inc.latitude,
                "longitude": inc.longitude,
                "file_hash": inc.file_hash,
                "vt_score": inc.vt_score,
                "yara_match": inc.yara_match
            })

        return {"incidents": result, "total": len(result)}
    finally:
        db.close()


@app.put("/api/incidents/{incident_id}/classify", tags=["الحوادث الأمنية"])
async def classify_incident(
    incident_id: int,
    classification: IncidentClassify,
    background_tasks: BackgroundTasks
):
    """
    تصنيف الحادثة من المحلل
    True Positive / False Positive / Negative
    """
    db = SessionLocal()
    try:
        incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if not incident:
            raise HTTPException(status_code=404, detail="الحادثة مب موجودة يا الغالي")

        # نحدّث التصنيف
        incident.classification = classification.classification
        incident.classified_by = classification.classified_by
        incident.status = "CLASSIFIED"
        db.commit()

        logger.info(f"📋 الحادثة #{incident_id} تصنفت: {classification.classification} بواسطة {classification.classified_by}")

        # نسجل في سجل المراقبة
        audit_data = {
            "actor": classification.classified_by,
            "role": "SOC_ANALYST",
            "action": f"CLASSIFY_INCIDENT #{incident_id}",
            "details": f"Classification: {classification.classification} for incident type: {incident.incident_type}",
            "status": "SUCCESS"
        }
        background_tasks.add_task(send_audit_log, audit_data)

        # نسجل في قاعدة البيانات بعد
        audit_log = AuditLogModel(
            actor=classification.classified_by,
            role="SOC_ANALYST",
            action=f"CLASSIFY_INCIDENT #{incident_id} as {classification.classification}",
            details=f"Incident: {incident.incident_type} | Severity: {incident.severity}",
            status="SUCCESS"
        )
        db.add(audit_log)
        db.commit()

        return {
            "status": "classified",
            "incident_id": incident_id,
            "classification": classification.classification,
            "message": "تم تصنيف الحادثة بنجاح ✅"
        }
    finally:
        db.close()


# =====================================================
# === AUDIT LOG ENDPOINTS - سجلات المراقبة ===
# =====================================================

@app.post("/api/audit-logs", tags=["سجلات المراقبة"])
async def create_audit_log(
    log_entry: AuditLogCreate,
    background_tasks: BackgroundTasks
):
    """
    تسجيل إجراء في سجل المراقبة
    كل دخول وخروج وإجراء ينسجل هني ويتنرسل للتيليقرام
    """
    db = SessionLocal()
    try:
        audit = AuditLogModel(
            actor=log_entry.actor,
            role=log_entry.role,
            action=log_entry.action,
            details=log_entry.details,
            ip_address=log_entry.ip_address,
            status=log_entry.status if hasattr(log_entry, 'status') and log_entry.status else "SUCCESS",
            timestamp=datetime.utcnow()
        )
        db.add(audit)
        db.commit()
        db.refresh(audit)

        logger.info(f"📋 سجل مراقبة: {log_entry.actor} - {log_entry.action}")

        # نرسل السجل على البوت الثاني
        background_tasks.add_task(send_audit_log, {
            "actor": log_entry.actor,
            "role": log_entry.role,
            "action": log_entry.action,
            "details": log_entry.details or "",
            "ip_address": log_entry.ip_address or "N/A",
            "status": "SUCCESS"
        })

        return {
            "status": "logged",
            "log_id": audit.id,
            "message": "تم تسجيل الإجراء بنجاح"
        }
    finally:
        db.close()


@app.get("/api/audit-logs", tags=["سجلات المراقبة"])
async def get_audit_logs(limit: int = Query(100, ge=1, le=500)):
    """جلب سجلات المراقبة"""
    db = SessionLocal()
    try:
        logs = db.query(AuditLogModel).order_by(
            AuditLogModel.timestamp.desc()
        ).limit(limit).all()

        result = []
        for log in logs:
            result.append({
                "id": log.id,
                "timestamp": log.timestamp.isoformat() if log.timestamp else None,
                "actor": log.actor,
                "role": log.role,
                "action": log.action,
                "details": log.details,
                "ip_address": log.ip_address,
                "status": log.status
            })

        return {"audit_logs": result, "total": len(result)}
    finally:
        db.close()


# =====================================================
# === FIM ALERT ENDPOINTS - تنبيهات مراقبة الملفات ===
# =====================================================

@app.post("/api/fim-alerts", tags=["مراقبة الملفات"])
async def create_fim_alert(
    alert: FIMAlertCreate,
    background_tasks: BackgroundTasks
):
    """
    تسجيل تنبيه مراقبة ملفات يديد
    يي من الـ agent لما يكتشف تغيير في الملفات
    """
    db = SessionLocal()
    try:
        fim = FIMAlertModel(
            event_type=alert.event_type,
            file_path=alert.file_path,
            file_hash=alert.file_hash,
            file_size=alert.file_size,
            risk_score=alert.risk_score,
            yara_match=alert.yara_match,
            vt_result=alert.vt_result,
            status="PENDING",
            timestamp=datetime.utcnow()
        )
        db.add(fim)
        db.commit()
        db.refresh(fim)

        logger.info(f"📁 تنبيه FIM: {alert.event_type} - {alert.file_path}")

        # لو المخاطرة عالية نسوي حادثة أمنية تلقائياً
        if alert.risk_score >= 60:
            incident_data = IncidentCreate(
                incident_type=f"FIM_{alert.event_type.upper()}",
                severity="CRITICAL" if alert.risk_score >= 80 else "HIGH",
                description=f"File Integrity Alert: {alert.event_type} on {alert.file_path} | YARA: {alert.yara_match or 'None'}",
                risk_score=alert.risk_score,
                file_hash=alert.file_hash,
                yara_match=alert.yara_match,
                vt_score=alert.vt_result,
                target_ip="UAE_SOC_HOST"
            )
            await create_incident(incident_data, background_tasks)

        return {
            "status": "recorded",
            "alert_id": fim.id,
            "risk_score": alert.risk_score,
            "message": "تم تسجيل تنبيه FIM"
        }
    finally:
        db.close()


@app.get("/api/fim-alerts", tags=["مراقبة الملفات"])
async def get_fim_alerts(limit: int = Query(100, ge=1, le=500)):
    """جلب تنبيهات مراقبة الملفات"""
    db = SessionLocal()
    try:
        alerts = db.query(FIMAlertModel).order_by(
            FIMAlertModel.timestamp.desc()
        ).limit(limit).all()

        result = []
        for a in alerts:
            result.append({
                "id": a.id,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "event_type": a.event_type,
                "file_path": a.file_path,
                "file_hash": a.file_hash,
                "file_size": a.file_size,
                "risk_score": a.risk_score,
                "yara_match": a.yara_match,
                "vt_result": a.vt_result,
                "status": a.status
            })

        return {"fim_alerts": result, "total": len(result)}
    finally:
        db.close()


# =====================================================
# === NETWORK CONTROL - التحكم بالشبكة ===
# =====================================================

@app.post("/api/network/action", tags=["التحكم بالشبكة"])
async def network_action(
    action: NetworkAction,
    background_tasks: BackgroundTasks
):
    """
    عزل أو استعادة الشبكة
    هذا الإجراء حساس - لازم محلل L2 أو أعلى
    """
    db = SessionLocal()
    try:
        if action.action.upper() not in ["ISOLATE", "RESTORE"]:
            raise HTTPException(status_code=400, detail="الإجراء لازم يكون ISOLATE أو RESTORE")

        is_isolating = action.action.upper() == "ISOLATE"
        status_text = "ISOLATED" if is_isolating else "OPERATIONAL"

        # نحدّث حالة النظام
        new_status = SystemStatusModel(
            network_status=status_text,
            isolation_active=is_isolating,
            action_by=action.analyst_name,
            notes=action.reason or f"Network {action.action} by {action.analyst_name}",
            timestamp=datetime.utcnow()
        )
        db.add(new_status)
        db.commit()

        logger.info(f"🌐 الشبكة: {status_text} بواسطة {action.analyst_name}")

        # نرسل تنبيه على تيليقرام
        action_emoji = "🚨" if is_isolating else "✅"
        alert_msg = f"""
{action_emoji} <b>UAE SOC - إجراء شبكة</b> {action_emoji}
━━━━━━━━━━━━━━━━━━━━━
🇦🇪 <b>Network Action Executed</b>
━━━━━━━━━━━━━━━━━━━━━

🌐 <b>الإجراء:</b> {action.action.upper()}
📊 <b>الحالة:</b> {status_text}
👤 <b>المنفذ:</b> {action.analyst_name}
📝 <b>السبب:</b> {action.reason or 'N/A'}
🕐 <b>الوقت:</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC

━━━━━━━━━━━━━━━━━━━━━
<i>UAE SOC Defense by Mohammed Alzaabi 🇦🇪</i>
"""
        background_tasks.add_task(
            send_telegram_message,
            ALERT_BOT_TOKEN,
            ALERT_CHAT_ID,
            alert_msg
        )

        # نسجل في المراقبة
        background_tasks.add_task(send_audit_log, {
            "actor": action.analyst_name,
            "role": "L2_INCIDENT_RESPONSE",
            "action": f"NETWORK_{action.action.upper()}",
            "details": f"Network {status_text} | Reason: {action.reason or 'N/A'}",
            "status": "SUCCESS"
        })

        # نسجل في قاعدة البيانات
        audit = AuditLogModel(
            actor=action.analyst_name,
            role="L2_INCIDENT_RESPONSE",
            action=f"NETWORK_{action.action.upper()}",
            details=f"Network set to {status_text}",
            status="SUCCESS"
        )
        db.add(audit)
        db.commit()

        return {
            "status": status_text,
            "isolation_active": is_isolating,
            "action_by": action.analyst_name,
            "message": f"تم {'عزل' if is_isolating else 'استعادة'} الشبكة بنجاح ✅"
        }
    finally:
        db.close()


@app.get("/api/network/status", tags=["التحكم بالشبكة"])
async def get_network_status():
    """جلب الحالة الحالية للشبكة"""
    db = SessionLocal()
    try:
        status = db.query(SystemStatusModel).order_by(
            SystemStatusModel.timestamp.desc()
        ).first()

        if status:
            return {
                "network_status": status.network_status,
                "isolation_active": status.isolation_active,
                "last_action_by": status.action_by,
                "last_update": status.timestamp.isoformat() if status.timestamp else None,
                "notes": status.notes
            }
        else:
            return {
                "network_status": "OPERATIONAL",
                "isolation_active": False,
                "last_action_by": "SYSTEM",
                "notes": "Default state"
            }
    finally:
        db.close()


# =====================================================
# === TELEGRAM WEBHOOK - استقبال أوامر من تيليقرام ===
# =====================================================

@app.post("/webhook/telegram/alert", tags=["Telegram Webhook"])
async def telegram_alert_webhook(request: Request, background_tasks: BackgroundTasks):
    """
    استقبال الضغطات على أزرار تيليقرام
    لما المحلل يضغط عزل أو استعادة من التيليقرام
    """
    try:
        data = await request.json()
        logger.info(f"📩 استقبلنا webhook من تيليقرام: {json.dumps(data, indent=2)}")

        # نشيك إذا في callback_query (ضغط زر)
        callback = data.get("callback_query")
        if callback:
            callback_data = callback.get("data", "")
            user = callback.get("from", {})
            username = user.get("first_name", "Unknown")

            # نعالج الإجراء حسب الزر المضغوط
            if callback_data.startswith("isolate_"):
                incident_id = callback_data.replace("isolate_", "")
                logger.info(f"🚨 {username} طلب عزل الشبكة - الحادثة #{incident_id}")

                # ننفذ العزل
                action = NetworkAction(
                    action="ISOLATE",
                    analyst_name=f"TG_{username}",
                    reason=f"Telegram callback - Incident #{incident_id}"
                )
                await network_action(action, background_tasks)

                # نرد على المستخدم في تيليقرام
                answer_url = f"https://api.telegram.org/bot{ALERT_BOT_TOKEN}/answerCallbackQuery"
                async with httpx.AsyncClient() as client:
                    await client.post(answer_url, json={
                        "callback_query_id": callback.get("id"),
                        "text": "🚨 تم عزل الشبكة فوراً!",
                        "show_alert": True
                    })

            elif callback_data.startswith("restore_"):
                incident_id = callback_data.replace("restore_", "")
                logger.info(f"✅ {username} طلب استعادة الشبكة - الحادثة #{incident_id}")

                action = NetworkAction(
                    action="RESTORE",
                    analyst_name=f"TG_{username}",
                    reason=f"Telegram callback - Incident #{incident_id}"
                )
                await network_action(action, background_tasks)

                answer_url = f"https://api.telegram.org/bot{ALERT_BOT_TOKEN}/answerCallbackQuery"
                async with httpx.AsyncClient() as client:
                    await client.post(answer_url, json={
                        "callback_query_id": callback.get("id"),
                        "text": "✅ تم استعادة الشبكة بنجاح!",
                        "show_alert": True
                    })

            elif callback_data.startswith("details_"):
                incident_id = int(callback_data.replace("details_", ""))
                db = SessionLocal()
                try:
                    inc = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
                    if inc:
                        detail_msg = f"""
📊 <b>تفاصيل الحادثة #{incident_id}</b>
━━━━━━━━━━━━━━━━━━━━━
📋 النوع: {inc.incident_type}
⚡ الخطورة: {inc.severity}
🎯 المخاطرة: {inc.risk_score}/100
📊 الحالة: {inc.status}
🔍 التصنيف: {inc.classification or 'لم يصنف بعد'}
👤 صنفها: {inc.classified_by or 'N/A'}
🌐 المصدر: {inc.source_ip or 'Unknown'}
🎯 الهدف: {inc.target_ip or 'N/A'}
📝 {inc.description}
━━━━━━━━━━━━━━━━━━━━━
"""
                        await send_telegram_message(ALERT_BOT_TOKEN, ALERT_CHAT_ID, detail_msg)
                finally:
                    db.close()

                answer_url = f"https://api.telegram.org/bot{ALERT_BOT_TOKEN}/answerCallbackQuery"
                async with httpx.AsyncClient() as client:
                    await client.post(answer_url, json={
                        "callback_query_id": callback.get("id"),
                        "text": "📊 تم إرسال التفاصيل",
                        "show_alert": False
                    })

        return {"status": "processed"}

    except Exception as e:
        logger.error(f"❌ خطأ في webhook: {str(e)}")
        return {"status": "error", "detail": str(e)}


# =====================================================
# === RED TEAM ATTACK INJECTION - حقن هجمات الريد تيم ===
# =====================================================

@app.post("/api/redteam/inject", tags=["Red Team"])
async def inject_attack(
    attack: AttackInjection,
    background_tasks: BackgroundTasks
):
    """
    حقن هجمة من فريق الريد تيم
    عشان نختبر جاهزية مركز العمليات الأمنية
    """
    import random

    # خريطة الهجمات مع تفاصيلها
    # كل نوع هجمة عنده بيانات مختلفة ومستوى خطورة
    attack_profiles = {
        "RANSOMWARE": {
            "severity": "CRITICAL",
            "risk_score": random.uniform(85, 99),
            "mitre_tactic": "Impact",
            "mitre_technique": "T1486 - Data Encrypted for Impact",
            "description": f"🔒 RANSOMWARE DETECTED: Encryption activity on target systems. Payload: {attack.custom_payload or 'CryptoLocker variant'}",
            "source_ips": ["185.220.101.42", "91.219.236.136", "45.153.160.2"],
            "countries": [("Russia", 55.7558, 37.6173), ("China", 39.9042, 116.4074), ("North Korea", 39.0392, 125.7625)],
            "yara": "Ransomware_Indicator"
        },
        "BRUTE_FORCE": {
            "severity": "HIGH",
            "risk_score": random.uniform(60, 85),
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1110 - Brute Force",
            "description": f"🔓 BRUTE FORCE ATTACK: Multiple failed authentication attempts detected. Intensity: {attack.intensity}",
            "source_ips": ["103.75.190.11", "202.169.44.82", "89.248.165.0"],
            "countries": [("Iran", 35.6892, 51.3890), ("Pakistan", 33.6844, 73.0479), ("Romania", 44.4268, 26.1025)],
            "yara": "BruteForce_Tool_Indicator"
        },
        "DDOS": {
            "severity": "CRITICAL",
            "risk_score": random.uniform(75, 95),
            "mitre_tactic": "Impact",
            "mitre_technique": "T1498 - Network Denial of Service",
            "description": f"🌊 DDoS ATTACK: Massive traffic flood detected. Type: SYN Flood + UDP Amplification. Target: {attack.target}",
            "source_ips": ["198.51.100.0", "203.0.113.0", "192.0.2.0"],
            "countries": [("China", 39.9042, 116.4074), ("Vietnam", 21.0278, 105.8342), ("Brazil", -15.7975, -47.8919)],
            "yara": "DDoS_Attack_Script"
        },
        "MALWARE": {
            "severity": "HIGH",
            "risk_score": random.uniform(70, 90),
            "mitre_tactic": "Execution",
            "mitre_technique": "T1204 - User Execution",
            "description": f"🦠 MALWARE DETECTED: Malicious binary execution. Signature: {attack.custom_payload or 'Emotet.Gen.2'}",
            "source_ips": ["45.33.32.156", "172.67.139.20", "104.21.2.50"],
            "countries": [("Russia", 55.7558, 37.6173), ("Ukraine", 50.4501, 30.5234), ("India", 28.6139, 77.2090)],
            "yara": "Malware_Generic_Signatures"
        },
        "WEBSHELL": {
            "severity": "CRITICAL",
            "risk_score": random.uniform(80, 95),
            "mitre_tactic": "Persistence",
            "mitre_technique": "T1505.003 - Web Shell",
            "description": f"🕸️ WEB SHELL: Unauthorized web shell uploaded to server. Path: /var/www/uploads/cmd.php",
            "source_ips": ["185.141.63.120", "91.109.190.30"],
            "countries": [("Turkey", 39.9334, 32.8597), ("Egypt", 30.0444, 31.2357)],
            "yara": "Webshell_Detection"
        }
    }

    # نختار بروفايل الهجمة
    profile = attack_profiles.get(
        attack.attack_type.upper(),
        attack_profiles["MALWARE"]
    )

    # نطبّق شدة المحاكاة على درجة المخاطرة بدل ما نخليها ثابتة
    requested_intensity = (attack.intensity or "MEDIUM").strip().upper()

    valid_intensities = {
        "LOW",
        "MEDIUM",
        "HIGH",
        "EXTREME"
    }

    if requested_intensity not in valid_intensities:
        requested_intensity = "MEDIUM"

    # هذي نطاقات آمنة لمحاكاة الحوادث داخل المختبر
    intensity_ranges = {
        "LOW": (10.0, 30.0),
        "MEDIUM": (31.0, 59.0),
        "HIGH": (60.0, 79.0),
        "EXTREME": (80.0, 100.0)
    }

    risk_min, risk_max = intensity_ranges[requested_intensity]
    effective_risk = round(random.uniform(risk_min, risk_max), 1)

    # نحدد مستوى الحادثة بناءً على شدة المحاكاة الفعلية
    if effective_risk >= 80:
        effective_severity = "CRITICAL"
    elif effective_risk >= 60:
        effective_severity = "HIGH"
    elif effective_risk >= 31:
        effective_severity = "MEDIUM"
    else:
        effective_severity = "LOW"

    # نختار IP ومصدر عشوائي
    source_ip = random.choice(profile["source_ips"])
    country_data = random.choice(profile["countries"])

    # نسوي الحادثة
    incident = IncidentCreate(
        incident_type=f"REDTEAM_{attack.attack_type.upper()}",
        severity=effective_severity,
        source_ip=source_ip,
        target_ip="10.0.0.1 (UAE SOC)",
        description=profile["description"],
        raw_data=json.dumps({
            "attack_type": attack.attack_type,
            "intensity": attack.intensity,
            "payload": attack.custom_payload,
            "injected_by": "RED_TEAM"
        }),
        risk_score=effective_risk,
        mitre_tactic=profile["mitre_tactic"],
        mitre_technique=profile["mitre_technique"],
        country_origin=country_data[0],
        latitude=country_data[1],
        longitude=country_data[2],
        yara_match=profile["yara"]
    )

    result = await create_incident(incident, background_tasks)

    # نسجل إن الريد تيم حقن هجمة
    background_tasks.add_task(send_audit_log, {
        "actor": "RED_TEAM_OPERATOR",
        "role": "RED_TEAM",
        "action": f"ATTACK_INJECTION: {attack.attack_type.upper()}",
        "details": f"Injected {attack.attack_type} attack with intensity {attack.intensity}",
        "status": "EXECUTED"
    })

    return {
        "status": "injected",
        "attack_type": attack.attack_type.upper(),
        "severity": effective_severity,
        "risk_score": effective_risk,
        "intensity": requested_intensity,
        "incident_id": result.get("incident_id"),
        "message": f"💀 هجمة {attack.attack_type} تم حقنها بنجاح في النظام"
    }


@app.post("/api/redteam/noise-stream", tags=["Red Team"])
async def noise_stream(
    duration_seconds: int = Query(30, ge=5, le=120),
    background_tasks: BackgroundTasks = None
):
    """
    تشغيل بث ضوضاء هجومية مستمرة
    يرسل هجمات عشوائية متتالية لاختبار النظام
    """
    import random

    attack_types = ["RANSOMWARE", "BRUTE_FORCE", "DDOS", "MALWARE", "WEBSHELL"]
    intensities = ["LOW", "MEDIUM", "HIGH", "EXTREME"]

    injected_count = 0
    max_attacks = min(duration_seconds // 3, 20)  # هجمة كل 3 ثواني، بحد أقصى 20

    for i in range(max_attacks):
        attack = AttackInjection(
            attack_type=random.choice(attack_types),
            intensity=random.choice(intensities),
            custom_payload=f"NoiseStream_Payload_{i+1}_{random.randint(1000,9999)}",
            target="UAE_SOC_STRESS_TEST"
        )
        try:
            await inject_attack(attack, background_tasks)
            injected_count += 1
        except Exception as e:
            logger.error(f"❌ خطأ في حقن الهجمة: {str(e)}")

    return {
        "status": "noise_stream_complete",
        "attacks_injected": injected_count,
        "duration_requested": duration_seconds,
        "message": f"💀 تم حقن {injected_count} هجمة ضوضائية بنجاح"
    }


# =====================================================
# === STATISTICS ENDPOINT - الإحصائيات ===
# =====================================================

@app.get("/api/stats", tags=["الإحصائيات"])
async def get_statistics():
    """
    إحصائيات شاملة عن النظام
    نستخدمها في الداشبورد عشان نعرض الأرقام
    """
    db = SessionLocal()
    try:
        total_incidents = db.query(IncidentModel).count()
        critical = db.query(IncidentModel).filter(IncidentModel.severity == "CRITICAL").count()
        high = db.query(IncidentModel).filter(IncidentModel.severity == "HIGH").count()
        medium = db.query(IncidentModel).filter(IncidentModel.severity == "MEDIUM").count()
        low = db.query(IncidentModel).filter(IncidentModel.severity == "LOW").count()

        open_incidents = db.query(IncidentModel).filter(IncidentModel.status == "OPEN").count()
        classified = db.query(IncidentModel).filter(IncidentModel.status == "CLASSIFIED").count()

        true_positives = db.query(IncidentModel).filter(
            IncidentModel.classification == "TRUE_POSITIVE"
        ).count()
        false_positives = db.query(IncidentModel).filter(
            IncidentModel.classification == "FALSE_POSITIVE"
        ).count()

        total_fim = db.query(FIMAlertModel).count()
        total_audits = db.query(AuditLogModel).count()

        # متوسط المخاطرة
        from sqlalchemy import func
        avg_risk = db.query(func.avg(IncidentModel.risk_score)).scalar() or 0

        # آخر 24 ساعة
        day_ago = datetime.utcnow() - timedelta(hours=24)
        last_24h = db.query(IncidentModel).filter(
            IncidentModel.timestamp >= day_ago
        ).count()

        # حالة الشبكة
        net_status = db.query(SystemStatusModel).order_by(
            SystemStatusModel.timestamp.desc()
        ).first()

        return {
            "total_incidents": total_incidents,
            "severity_breakdown": {
                "CRITICAL": critical,
                "HIGH": high,
                "MEDIUM": medium,
                "LOW": low
            },
            "status_breakdown": {
                "OPEN": open_incidents,
                "CLASSIFIED": classified
            },
            "classification_breakdown": {
                "TRUE_POSITIVE": true_positives,
                "FALSE_POSITIVE": false_positives
            },
            "total_fim_alerts": total_fim,
            "total_audit_logs": total_audits,
            "average_risk_score": round(avg_risk, 1),
            "incidents_last_24h": last_24h,
            "network_status": net_status.network_status if net_status else "OPERATIONAL",
            "network_isolated": net_status.isolation_active if net_status else False,
            "developer": "Mohammed Alzaabi 🇦🇪"
        }
    finally:
        db.close()


# =====================================================
# === VIRUSTOTAL LOOKUP - فحص الملفات ===
# =====================================================

@app.post("/api/virustotal/lookup", tags=["VirusTotal"])
async def virustotal_lookup(file_hash: str = Body(..., embed=True)):
    """
    فحص هاش الملف عبر فايروس توتال
    نشوف كم محرك كشف إن الملف خبيث
    """
    try:
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": VT_API_KEY}

        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                total = sum(stats.values())

                return {
                    "hash": file_hash,
                    "malicious": malicious,
                    "total_engines": total,
                    "score": f"{malicious}/{total}",
                    "status": "MALICIOUS" if malicious > 0 else "CLEAN",
                    "raw_stats": stats
                }
            elif response.status_code == 404:
                return {
                    "hash": file_hash,
                    "status": "NOT_FOUND",
                    "message": "الملف مب موجود في قاعدة بيانات فايروس توتال"
                }
            else:
                return {
                    "hash": file_hash,
                    "status": "ERROR",
                    "message": f"خطأ من فايروس توتال: {response.status_code}"
                }
    except Exception as e:
        return {
            "hash": file_hash,
            "status": "ERROR",
            "message": f"خطأ في الاتصال: {str(e)}"
        }


# =====================================================
# === تشغيل السيرفر ===
# =====================================================

if __name__ == "__main__":
    import uvicorn

    # هالجزء يشغّل السيرفر لما نشغل الملف مباشرة
    logger.info("🇦🇪 يالله نشغل سيرفر UAE SOC Defense...")
    uvicorn.run(
        "app:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
