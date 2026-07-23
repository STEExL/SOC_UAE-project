"""
=====================================================
🇦🇪 UAE SOC Defense - Host Agent & Endpoint Collector
المطور: محمد الزعابي
=====================================================
هالملف هو الإيجنت اللي يراقب الجهاز بشكل مستمر
يراقب الملفات، يسكن بـ YARA، يفحص بفايروس توتال
ويحسب مخاطر سلوكية باستخدام الذكاء الاصطناعي
=====================================================
"""

# === استيراد المكتبات - يالله بسم الله ===
import os
import sys
import time
import json
import hashlib
import logging
import threading
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Dict, List

# === مكتبات المراقبة والتحليل ===
import psutil
import requests
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# === محاولة استيراد YARA (لو مب موجود نسوي محاكاة) ===
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
    # لو ما لقينا مكتبة yara نشتغل بالمحاكاة
    # مب مشكلة، نسوي simulation

from dotenv import load_dotenv

# === تحميل الإعدادات ===
load_dotenv()

# === إعداد اللوقر ===
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | 🇦🇪 SOC Agent | %(levelname)s | %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger("UAE_SOC_Agent")

# === المتغيرات الأساسية ===
API_BASE_URL = os.getenv("API_BASE_URL", "http://localhost:8000")
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "ca09463caac364882302cd90357a14217a99c1d6d5d5f46f22a5fa6316f9e221")
WATCH_DIRECTORY = os.getenv("WATCH_DIRECTORY", "./monitored_files")

# نسوي المجلد المراقب لو ما كان موجود
os.makedirs(WATCH_DIRECTORY, exist_ok=True)


# =====================================================
# محرك YARA Rules - كشف التوقيعات الخبيثة
# =====================================================

class YARAEngine:
    """
    محرك كشف التوقيعات الخبيثة
    يستخدم قواعد YARA عشان يسكن الملفات المشبوهة
    لو مكتبة YARA مب موجودة نسوي محاكاة ذكية
    """

    def __init__(self):
        """نحمّل قواعد YARA أو نسوي محاكاة"""
        self.rules = None
        self.yara_file = "./yara_rules/malware_rules.yar"

        if YARA_AVAILABLE and os.path.exists(self.yara_file):
            try:
                self.rules = yara.compile(filepath=self.yara_file)
                logger.info("✅ تم تحميل قواعد YARA بنجاح - ما شاء الله")
            except Exception as e:
                logger.warning(f"⚠️ خطأ في تحميل YARA: {e} - نستخدم المحاكاة")
                self.rules = None
        else:
            logger.info("ℹ️ YARA مب متوفر - نشتغل بالمحاكاة الذكية")

        # كلمات مفتاحية خبيثة للمحاكاة
        # لو ما عندنا YARA، نستخدم هالقائمة للكشف
        self.malicious_keywords = {
            "ransomware": [
                "encrypted", "ransom", "bitcoin", "decrypt", "locked",
                "pay", "cryptocurrency", "RANSOM_NOTE", ".encrypted", ".crypto"
            ],
            "malware": [
                "malware_payload", "reverse_shell", "keylogger",
                "trojan_horse", "rootkit_install", "backdoor_access",
                "c2_server", "exfiltrate_data"
            ],
            "brute_force": [
                "brute_force", "password_crack", "hydra_attack",
                "dictionary_attack", "credential_stuff"
            ],
            "ddos": [
                "ddos_attack", "syn_flood", "udp_flood",
                "slowloris", "botnet_command"
            ],
            "webshell": [
                "eval(base64_decode", "system($_GET",
                "exec($_POST", "shell_exec", "passthru"
            ]
        }

    def scan_file(self, file_path: str) -> Dict:
        """
        نسكن الملف ونشوف إذا فيه شي خبيث
        نرجع النتيجة مع اسم القاعدة المتطابقة
        """
        result = {
            "matched": False,
            "rule_name": None,
            "severity": "LOW",
            "details": ""
        }

        try:
            # أول شي نحاول بـ YARA الحقيقي
            if self.rules and os.path.exists(file_path):
                try:
                    matches = self.rules.match(file_path)
                    if matches:
                        result["matched"] = True
                        result["rule_name"] = matches[0].rule
                        result["severity"] = matches[0].meta.get("severity", "HIGH")
                        result["details"] = f"YARA Rule Match: {matches[0].rule}"
                        logger.warning(f"🚨 YARA تطابق! {matches[0].rule} في {file_path}")
                        return result
                except Exception:
                    pass

            # لو ما لقينا تطابق بـ YARA، نسكن يدوياً بالكلمات المفتاحية
            if os.path.exists(file_path):
                try:
                    with open(file_path, 'r', errors='ignore') as f:
                        content = f.read().lower()

                    for category, keywords in self.malicious_keywords.items():
                        for keyword in keywords:
                            if keyword.lower() in content:
                                result["matched"] = True
                                result["rule_name"] = f"{category.upper()}_Indicator"
                                result["severity"] = "CRITICAL" if category in ["ransomware", "webshell"] else "HIGH"
                                result["details"] = f"Keyword match: '{keyword}' in category: {category}"
                                logger.warning(f"🚨 كلمة مفتاحية خبيثة! '{keyword}' في {file_path}")
                                return result
                except Exception:
                    pass

        except Exception as e:
            logger.error(f"❌ خطأ في سكن الملف: {str(e)}")

        return result

    def scan_content(self, content: str) -> Dict:
        """نسكن محتوى نصي مباشرة بدون ملف"""
        result = {
            "matched": False,
            "rule_name": None,
            "severity": "LOW",
            "details": ""
        }

        content_lower = content.lower()
        for category, keywords in self.malicious_keywords.items():
            for keyword in keywords:
                if keyword.lower() in content_lower:
                    result["matched"] = True
                    result["rule_name"] = f"{category.upper()}_Indicator"
                    result["severity"] = "CRITICAL" if category in ["ransomware", "webshell"] else "HIGH"
                    result["details"] = f"Content keyword match: '{keyword}'"
                    return result

        return result


# =====================================================
# VirusTotal Integration - فحص الملفات عبر الإنترنت
# =====================================================

class VirusTotalScanner:
    """
    التكامل مع فايروس توتال
    نرسل هاش الملف ونشوف نتائج الفحص من كل المحركات
    """

    def __init__(self):
        """نجهز الماسح مع المفتاح"""
        self.api_key = VT_API_KEY
        self.base_url = "https://www.virustotal.com/api/v3"
        self.headers = {"x-apikey": self.api_key}
        # كاش عشان ما نرسل نفس الهاش مرتين
        self.cache = {}

    def calculate_file_hash(self, file_path: str) -> Optional[str]:
        """
        نحسب SHA256 hash حق الملف
        هذا الهاش نرسله لفايروس توتال
        """
        try:
            sha256_hash = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(chunk)
            return sha256_hash.hexdigest()
        except Exception as e:
            logger.error(f"❌ ما قدرنا نحسب الهاش: {str(e)}")
            return None

    def lookup_hash(self, file_hash: str) -> Dict:
        """
        نبحث عن الهاش في فايروس توتال
        نشوف كم محرك اكتشف إن الملف خبيث
        """
        # نشيك الكاش أول
        if file_hash in self.cache:
            logger.info(f"📦 نتيجة VT من الكاش: {file_hash[:16]}...")
            return self.cache[file_hash]

        result = {
            "hash": file_hash,
            "malicious": 0,
            "total": 0,
            "score": "0/0",
            "status": "UNKNOWN",
            "engines": []
        }

        try:
            url = f"{self.base_url}/files/{file_hash}"
            response = requests.get(url, headers=self.headers, timeout=15)

            if response.status_code == 200:
                data = response.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})

                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                total = sum(stats.values())

                result["malicious"] = malicious + suspicious
                result["total"] = total
                result["score"] = f"{malicious + suspicious}/{total}"
                result["status"] = "MALICIOUS" if (malicious + suspicious) > 0 else "CLEAN"

                # نياخذ أسماء المحركات اللي اكتشفت
                analysis = attrs.get("last_analysis_results", {})
                detected_engines = [
                    name for name, info in analysis.items()
                    if info.get("category") in ["malicious", "suspicious"]
                ]
                result["engines"] = detected_engines[:10]  # أول 10 محركات بس

                logger.info(f"🔍 VT نتيجة: {result['score']} - {result['status']}")

            elif response.status_code == 404:
                result["status"] = "NOT_FOUND"
                logger.info(f"ℹ️ الهاش مب موجود في VT: {file_hash[:16]}...")

            elif response.status_code == 429:
                result["status"] = "RATE_LIMITED"
                logger.warning("⚠️ وصلنا حد الاستخدام حق فايروس توتال")

            # نحفظ في الكاش
            self.cache[file_hash] = result

        except requests.exceptions.Timeout:
            result["status"] = "TIMEOUT"
            logger.warning("⚠️ فايروس توتال ما رد بالوقت المحدد")
        except Exception as e:
            result["status"] = "ERROR"
            logger.error(f"❌ خطأ في VT: {str(e)}")

        return result

    def scan_file(self, file_path: str) -> Dict:
        """نفحص ملف كامل - نحسب الهاش ونبحث عنه"""
        file_hash = self.calculate_file_hash(file_path)
        if file_hash:
            result = self.lookup_hash(file_hash)
            result["file_path"] = file_path
            return result
        return {"status": "HASH_ERROR", "file_path": file_path}


# =====================================================
# AI Anomaly Detection - كشف الشذوذ بالذكاء الاصطناعي
# =====================================================

class AIAnomalyDetector:
    """
    محاكاة كشف الشذوذ السلوكي
    يستخدم psutil عشان يراقب موارد الجهاز
    ويحسب درجة المخاطرة بناءً على السلوك الغير طبيعي
    """

    def __init__(self):
        """نجهز الكاشف مع القيم الأساسية"""
        # القيم الطبيعية للمقارنة
        self.baseline_cpu = 30.0       # استخدام CPU الطبيعي
        self.baseline_memory = 50.0     # استخدام الذاكرة الطبيعي
        self.baseline_disk_io = 1000.0  # عمليات القرص الطبيعية
        self.baseline_net_io = 5000.0   # حركة الشبكة الطبيعية

        # سجل القيم السابقة عشان نقارن
        self.history = {
            "cpu": [],
            "memory": [],
            "disk_io": [],
            "network_io": [],
            "file_changes": []
        }

        # عدد العينات اللي نحتفظ فيها
        self.max_history = 100

        # عداد التغييرات السريعة في الملفات
        self.rapid_file_change_count = 0
        self.last_file_change_reset = datetime.utcnow()

        logger.info("🤖 محرك كشف الشذوذ بالذكاء الاصطناعي جاهز - تمام")

    def collect_system_metrics(self) -> Dict:
        """
        نجمع بيانات النظام الحالية
        CPU، الذاكرة، القرص، والشبكة
        """
        try:
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk_io = psutil.disk_io_counters()
            net_io = psutil.net_io_counters()

            metrics = {
                "timestamp": datetime.utcnow().isoformat(),
                "cpu_percent": cpu_percent,
                "memory_percent": memory.percent,
                "memory_used_gb": round(memory.used / (1024**3), 2),
                "memory_total_gb": round(memory.total / (1024**3), 2),
                "disk_read_bytes": disk_io.read_bytes if disk_io else 0,
                "disk_write_bytes": disk_io.write_bytes if disk_io else 0,
                "net_bytes_sent": net_io.bytes_sent if net_io else 0,
                "net_bytes_recv": net_io.bytes_recv if net_io else 0,
                "process_count": len(psutil.pids()),
                "rapid_file_changes": self.rapid_file_change_count
            }

            # نضيف للسجل
            self.history["cpu"].append(cpu_percent)
            self.history["memory"].append(memory.percent)

            # نحافظ على حجم السجل
            for key in self.history:
                if len(self.history[key]) > self.max_history:
                    self.history[key] = self.history[key][-self.max_history:]

            return metrics

        except Exception as e:
            logger.error(f"❌ خطأ في جمع بيانات النظام: {str(e)}")
            return {}

    def calculate_risk_score(self, metrics: Dict = None) -> Dict:
        """
        نحسب درجة المخاطرة الديناميكية
        بناءً على عدة عوامل وسلوكيات
        """
        if metrics is None:
            metrics = self.collect_system_metrics()

        risk_factors = []
        total_risk = 0.0

        # === عامل 1: استخدام CPU غير طبيعي ===
        cpu = metrics.get("cpu_percent", 0)
        if cpu > 90:
            cpu_risk = 30.0
            risk_factors.append(f"🔴 CPU حرج: {cpu}%")
        elif cpu > 70:
            cpu_risk = 15.0
            risk_factors.append(f"🟠 CPU عالي: {cpu}%")
        elif cpu > 50:
            cpu_risk = 5.0
            risk_factors.append(f"🟡 CPU متوسط: {cpu}%")
        else:
            cpu_risk = 0.0
        total_risk += cpu_risk

        # === عامل 2: استخدام الذاكرة ===
        mem = metrics.get("memory_percent", 0)
        if mem > 90:
            mem_risk = 25.0
            risk_factors.append(f"🔴 ذاكرة حرجة: {mem}%")
        elif mem > 75:
            mem_risk = 10.0
            risk_factors.append(f"🟠 ذاكرة عالية: {mem}%")
        else:
            mem_risk = 0.0
        total_risk += mem_risk

        # === عامل 3: تغييرات الملفات السريعة ===
        file_changes = self.rapid_file_change_count
        if file_changes > 50:
            fc_risk = 35.0
            risk_factors.append(f"🔴 تغييرات ملفات سريعة جداً: {file_changes}")
        elif file_changes > 20:
            fc_risk = 20.0
            risk_factors.append(f"🟠 تغييرات ملفات مريبة: {file_changes}")
        elif file_changes > 5:
            fc_risk = 8.0
            risk_factors.append(f"🟡 تغييرات ملفات: {file_changes}")
        else:
            fc_risk = 0.0
        total_risk += fc_risk

        # === عامل 4: عدد العمليات الجارية ===
        proc_count = metrics.get("process_count", 0)
        if proc_count > 300:
            proc_risk = 10.0
            risk_factors.append(f"🟠 عمليات كثيرة: {proc_count}")
        else:
            proc_risk = 0.0
        total_risk += proc_risk

        # === عامل 5: تقلبات CPU (انحراف معياري) ===
        if len(self.history["cpu"]) >= 10:
            import statistics
            cpu_std = statistics.stdev(self.history["cpu"][-10:])
            if cpu_std > 25:
                volatility_risk = 15.0
                risk_factors.append(f"🔴 تقلبات CPU عالية: σ={cpu_std:.1f}")
                total_risk += volatility_risk

        # نحدد مستوى المخاطرة الكلي
        total_risk = min(total_risk, 100.0)

        if total_risk >= 80:
            risk_level = "CRITICAL"
        elif total_risk >= 60:
            risk_level = "HIGH"
        elif total_risk >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "risk_score": round(total_risk, 1),
            "risk_level": risk_level,
            "factors": risk_factors,
            "metrics": metrics,
            "timestamp": datetime.utcnow().isoformat()
        }

    def register_file_change(self):
        """نسجل تغيير ملف عشان نتابع السرعة"""
        # نريسيت العداد كل 5 دقايق
        now = datetime.utcnow()
        if (now - self.last_file_change_reset).seconds > 300:
            self.rapid_file_change_count = 0
            self.last_file_change_reset = now

        self.rapid_file_change_count += 1

    def get_behavioral_analysis(self) -> Dict:
        """
        تحليل سلوكي شامل
        نرجع كل البيانات للداشبورد
        """
        metrics = self.collect_system_metrics()
        risk = self.calculate_risk_score(metrics)

        return {
            "current_metrics": metrics,
            "risk_assessment": risk,
            "cpu_history": self.history["cpu"][-50:],
            "memory_history": self.history["memory"][-50:],
            "file_change_rate": self.rapid_file_change_count,
            "analysis_time": datetime.utcnow().isoformat()
        }


# =====================================================
# File Integrity Monitor - مراقب سلامة الملفات
# =====================================================

class SOCFileHandler(FileSystemEventHandler):
    """
    معالج أحداث الملفات
    يستقبل كل حدث (إنشاء/تعديل/حذف/نقل) ويعالجه
    """

    def __init__(self):
        """نجهز كل المحركات والأدوات"""
        super().__init__()
        self.yara_engine = YARAEngine()
        self.vt_scanner = VirusTotalScanner()
        self.anomaly_detector = AIAnomalyDetector()

        # نتجنب الأحداث المكررة
        self.last_events = {}
        self.debounce_seconds = 2

        logger.info("📁 معالج أحداث الملفات جاهز - نراقب كل شي")

    def _should_process(self, file_path: str) -> bool:
        """نشيك إذا لازم نعالج هالحدث أو نتجاهله (تكرار)"""
        now = time.time()
        last = self.last_events.get(file_path, 0)
        if now - last < self.debounce_seconds:
            return False
        self.last_events[file_path] = now
        return True

    def _process_event(self, event_type: str, file_path: str):
        """
        المعالجة الرئيسية لكل حدث ملف
        نسكن بـ YARA، نفحص بـ VT، ونحسب المخاطرة
        """
        if not self._should_process(file_path):
            return

        # تجاهل الملفات المؤقتة والنظام
        ignored_extensions = ['.pyc', '.pyo', '.swp', '.tmp', '.log', '.db', '.db-journal']
        if any(file_path.endswith(ext) for ext in ignored_extensions):
            return

        logger.info(f"📄 حدث ملف: {event_type} - {file_path}")

        # نسجل التغيير في كاشف الشذوذ
        self.anomaly_detector.register_file_change()

        # === سكن YARA ===
        yara_result = {"matched": False, "rule_name": None, "severity": "LOW"}
        if event_type in ["created", "modified"] and os.path.exists(file_path):
            yara_result = self.yara_engine.scan_file(file_path)

        # === فحص VirusTotal ===
        vt_result = {"status": "SKIPPED", "score": "N/A"}
        file_hash = None
        file_size = 0

        if os.path.exists(file_path):
            try:
                file_size = os.path.getsize(file_path)
                # نحسب الهاش
                file_hash = self.vt_scanner.calculate_file_hash(file_path)

                # نفحص بـ VT بس لو الملف مشبوه أو فيه YARA match
                if yara_result["matched"] and file_hash:
                    vt_result = self.vt_scanner.lookup_hash(file_hash)
                    logger.info(f"🔍 VT فحص: {vt_result.get('score', 'N/A')}")
            except Exception:
                pass

        # === حساب المخاطرة ===
        risk_score = 0.0
        if yara_result["matched"]:
            risk_score += 50.0
            if yara_result["severity"] == "CRITICAL":
                risk_score += 30.0
            elif yara_result["severity"] == "HIGH":
                risk_score += 20.0

        if vt_result.get("status") == "MALICIOUS":
            malicious_count = vt_result.get("malicious", 0)
            risk_score += min(malicious_count * 3, 30)

        # نضيف مخاطرة التغييرات السريعة
        ai_risk = self.anomaly_detector.calculate_risk_score()
        risk_score += ai_risk["risk_score"] * 0.2

        risk_score = min(risk_score, 100.0)

        # === نرسل التنبيه للسيرفر ===
        alert_data = {
            "event_type": event_type,
            "file_path": file_path,
            "file_hash": file_hash,
            "file_size": file_size,
            "risk_score": round(risk_score, 1),
            "yara_match": yara_result.get("rule_name"),
            "vt_result": json.dumps(vt_result) if vt_result else None
        }

        try:
            response = requests.post(
                f"{API_BASE_URL}/api/fim-alerts",
                json=alert_data,
                timeout=10
            )
            if response.status_code == 200:
                logger.info(f"✅ تم إرسال تنبيه FIM للسيرفر - المخاطرة: {risk_score:.1f}")
            else:
                logger.warning(f"⚠️ السيرفر رد بـ: {response.status_code}")
        except requests.exceptions.ConnectionError:
            logger.warning("⚠️ ما قدرنا نتصل بالسيرفر - نخزن محلياً")
            # نخزن التنبيه محلياً لو السيرفر مب شغّال
            self._store_locally(alert_data)
        except Exception as e:
            logger.error(f"❌ خطأ في إرسال التنبيه: {str(e)}")

    def _store_locally(self, alert_data: Dict):
        """نخزن التنبيه محلياً لو السيرفر مب متوفر"""
        try:
            local_file = "./pending_alerts.json"
            pending = []
            if os.path.exists(local_file):
                with open(local_file, 'r') as f:
                    pending = json.load(f)

            alert_data["stored_at"] = datetime.utcnow().isoformat()
            pending.append(alert_data)

            with open(local_file, 'w') as f:
                json.dump(pending, f, indent=2)

            logger.info(f"💾 تم حفظ التنبيه محلياً - الإجمالي: {len(pending)}")
        except Exception as e:
            logger.error(f"❌ خطأ في الحفظ المحلي: {str(e)}")

    # === معالجات الأحداث ===
    def on_created(self, event):
        """ملف يديد تم إنشاؤه"""
        if not event.is_directory:
            self._process_event("created", event.src_path)

    def on_modified(self, event):
        """ملف تم تعديله"""
        if not event.is_directory:
            self._process_event("modified", event.src_path)

    def on_deleted(self, event):
        """ملف تم حذفه"""
        if not event.is_directory:
            self._process_event("deleted", event.src_path)

    def on_moved(self, event):
        """ملف تم نقله"""
        if not event.is_directory:
            self._process_event("moved", event.dest_path)


# =====================================================
# مراقب الصحة الدوري - System Health Monitor
# =====================================================

class SystemHealthMonitor:
    """
    يراقب صحة النظام بشكل دوري
    ويرسل تقارير للسيرفر كل فترة
    """

    def __init__(self, anomaly_detector: AIAnomalyDetector, interval: int = 60):
        """
        نجهز المراقب الدوري
        interval: كم ثانية بين كل فحص
        """
        self.anomaly_detector = anomaly_detector
        self.interval = interval
        self.running = False
        self.thread = None

    def start(self):
        """نبدأ المراقبة الدورية في thread منفصل"""
        self.running = True
        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()
        logger.info(f"💓 مراقب صحة النظام شغّال - كل {self.interval} ثانية")

    def stop(self):
        """نوقف المراقبة"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)

    def _monitor_loop(self):
        """الحلقة الرئيسية للمراقبة"""
        while self.running:
            try:
                analysis = self.anomaly_detector.get_behavioral_analysis()
                risk = analysis["risk_assessment"]

                # لو المخاطرة عالية نرسل تنبيه
                if risk["risk_score"] >= 60:
                    logger.warning(
                        f"⚠️ مخاطرة عالية! Score: {risk['risk_score']} - Level: {risk['risk_level']}"
                    )

                    # نرسل حادثة للسيرفر
                    try:
                        incident_data = {
                            "incident_type": "AI_ANOMALY_DETECTION",
                            "severity": risk["risk_level"],
                            "description": f"AI Behavioral Anomaly: {', '.join(risk['factors'])}",
                            "risk_score": risk["risk_score"],
                            "target_ip": "UAE_SOC_HOST",
                            "raw_data": json.dumps(analysis["current_metrics"])
                        }
                        requests.post(
                            f"{API_BASE_URL}/api/incidents",
                            json=incident_data,
                            timeout=10
                        )
                    except Exception:
                        pass

                else:
                    logger.info(
                        f"💚 النظام سليم - المخاطرة: {risk['risk_score']:.1f} "
                        f"CPU: {analysis['current_metrics'].get('cpu_percent', 0)}% "
                        f"MEM: {analysis['current_metrics'].get('memory_percent', 0)}%"
                    )

            except Exception as e:
                logger.error(f"❌ خطأ في المراقبة الدورية: {str(e)}")

            time.sleep(self.interval)


# =====================================================
# تشغيل الإيجنت - Main Entry Point
# =====================================================

def main():
    """
    الدالة الرئيسية لتشغيل الإيجنت
    تشغّل كل المكونات: FIM + YARA + VT + AI
    """
    logger.info("🇦🇪 ═══════════════════════════════════════════")
    logger.info("🇦🇪  UAE SOC Defense Agent - بدأ التشغيل")
    logger.info("🇦🇪  المطور: محمد الزعابي")
    logger.info("🇦🇪  المجلد المراقب: " + WATCH_DIRECTORY)
    logger.info("🇦🇪 ═══════════════════════════════════════════")

    # نسوي معالج الأحداث
    file_handler = SOCFileHandler()

    # نسوي مراقب الصحة الدوري
    health_monitor = SystemHealthMonitor(
        anomaly_detector=file_handler.anomaly_detector,
        interval=60  # كل دقيقة
    )

    # نبدأ مراقبة الملفات
    observer = Observer()
    observer.schedule(file_handler, WATCH_DIRECTORY, recursive=True)

    try:
        observer.start()
        logger.info(f"👁️ بدأت مراقبة الملفات في: {WATCH_DIRECTORY}")

        # نبدأ مراقبة الصحة
        health_monitor.start()

        # نرسل إشعار إن الإيجنت شغّال
        try:
            requests.post(
                f"{API_BASE_URL}/api/audit-logs",
                json={
                    "actor": "SOC_AGENT",
                    "role": "SYSTEM_AGENT",
                    "action": "AGENT_STARTED",
                    "details": f"Host agent started monitoring: {WATCH_DIRECTORY} | YARA: {'Active' if YARA_AVAILABLE else 'Simulation'}"
                },
                timeout=5
            )
        except Exception:
            logger.info("ℹ️ السيرفر مب شغّال حالياً - الإيجنت يشتغل مستقل")

        logger.info("✅ الإيجنت شغّال ويراقب - اضغط Ctrl+C للإيقاف")
        logger.info("💡 نصيحة: سوي ملف في مجلد monitored_files عشان تشوف الإيجنت يشتغل")

        # ننتظر للأبد (أو لين المستخدم يوقف)
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        logger.info("🛑 يتم إيقاف الإيجنت...")
        observer.stop()
        health_monitor.stop()
        logger.info("🇦🇪 الإيجنت توقف - الله يحفظ الإمارات")

    observer.join()


if __name__ == "__main__":
    main()
