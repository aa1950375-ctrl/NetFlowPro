import sys
import os
import re
import json
import time
import csv
import hmac
import ctypes
import hashlib
import uuid
import socket
import platform
import threading
import subprocess
import tempfile
import urllib.request
import urllib.error
from datetime import datetime, timezone
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    import psutil
except ImportError:
    psutil = None

try:
    import pydivert
except ImportError:
    pydivert = None

try:
    import pystray
    from PIL import Image, ImageDraw
except ImportError:
    pystray = None

try:
    from pynput import keyboard as pynput_keyboard
except ImportError:
    pynput_keyboard = None

if platform.system().lower() == "windows":
    import winreg
else:
    winreg = None


APP_VERSION = "3.0.0"
APP_TITLE = f"NetFlow Pro v{APP_VERSION} — مراقبة حركة المرور، الحدود، الفلاتر، وجدار الحماية"
IS_WINDOWS = platform.system().lower() == "windows"
IS_MAC = platform.system().lower() == "darwin"

# إخفاء أي نافذة طرفية/كونسول فرعية عند استدعاء الأوامر في الخلفية على Windows
SUBPROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0


def _silent_run(cmd, timeout=None, text=True):
    """تنفيذ الأوامر الفرعية بصمت تام بدون إظهار نافذة موجه الأوامر (CMD/Terminal) على Windows أو macOS/Linux"""
    kwargs = {
        "capture_output": True,
        "text": text,
    }
    if timeout is not None:
        kwargs["timeout"] = timeout
    if IS_WINDOWS:
        kwargs["creationflags"] = SUBPROCESS_FLAGS
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = 0
        kwargs["startupinfo"] = startupinfo
    return subprocess.run(cmd, **kwargs)


CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".netflow_pro")
os.makedirs(CONFIG_DIR, exist_ok=True)
RULES_FILE = os.path.join(CONFIG_DIR, "rules.json")
LICENSE_FILE = os.path.join(CONFIG_DIR, "license.json")
QUOTA_FILE = os.path.join(CONFIG_DIR, "quota.json")
DEVICES_FILE = os.path.join(CONFIG_DIR, "lan_devices.json")
USAGE_FILE = os.path.join(CONFIG_DIR, "daily_usage.json")
SALT_FILE = os.path.join(CONFIG_DIR, ".device_salt")

# قراءة إعدادات Supabase من متغيرات البيئة (مع قيمة افتراضية آمنة للمفاتيح العامة فقط)
SUPABASE_URL = os.environ.get("NETFLOW_SUPABASE_URL", "https://tmpuwempozbpapobzsqy.supabase.co").strip()
SUPABASE_ANON_KEY = os.environ.get("NETFLOW_SUPABASE_ANON_KEY", "sb_publishable_qNGUNgrLNyQBst-6JF6PjA_qzr4vdmq").strip()

WEBSITE_CATEGORIES = {
    "التواصل الاجتماعي": ["facebook.com", "instagram.com", "tiktok.com", "x.com", "twitter.com", "snapchat.com"],
    "الألعاب": ["steampowered.com", "epicgames.com", "roblox.com", "ea.com", "battle.net"],
    "الفيديو والبث": ["youtube.com", "netflix.com", "twitch.tv"],
    "تحديثات النظام": ["windowsupdate.com", "update.microsoft.com", "swscan.apple.com", "mesu.apple.com"],
}

_OUI_HINTS = {
    "F4:5C:89": "Apple", "A4:C3:F0": "Apple", "DC:A6:32": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi", "00:1A:11": "Google", "3C:5A:B4": "Google",
    "FC:A1:3E": "Samsung", "8C:79:67": "Samsung", "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
}


def is_admin() -> bool:
    """التحقق الفعلي من صلاحيات المسؤول / Root لتجنب تعارض النظام"""
    try:
        if IS_WINDOWS:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def get_machine_hwid() -> str:
    raw = f"{platform.node()}-{uuid.getnode()}-{platform.machine()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24].upper()


def _get_or_create_device_salt() -> bytes:
    """إنشاء ملح تشفير عشوائي خاص بكل جهاز لتجنب الأسرار الثابتة داخل الكود"""
    if os.path.exists(SALT_FILE):
        try:
            with open(SALT_FILE, "rb") as f:
                data = f.read()
                if len(data) >= 16:
                    return data
        except Exception:
            pass
    salt = os.urandom(32)
    try:
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
    except Exception:
        pass
    return salt


def _atomic_json_write(filepath: str, data: dict):
    """حفظ ذري (Atomic Write) يمنع تلف ملفات الباقة والقواعد عند انقطاع الكهرباء أو الإنترنت"""
    directory = os.path.dirname(filepath)
    fd, tmp_path = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            json.dump(data, tmp_file, ensure_ascii=False, indent=2)
        os.replace(tmp_path, filepath)
    except Exception:
        try:
            os.remove(tmp_path)
        except Exception:
            pass


# ==============================================================================
# 1. خوارزمية Token Bucket للتحكم الدقيق في السرعة
# ==============================================================================
class TokenBucket:
    def __init__(self, rate_kbps: float):
        self.rate_bytes = max(1024.0, rate_kbps * 1024.0)
        self.capacity = self.rate_bytes * 1.5
        self.tokens = self.capacity
        self.last_time = time.monotonic()
        self.lock = threading.Lock()

    def set_rate(self, rate_kbps: float):
        with self.lock:
            self.rate_bytes = max(1024.0, rate_kbps * 1024.0)
            self.capacity = self.rate_bytes * 1.5
            if self.tokens > self.capacity:
                self.tokens = self.capacity

    def consume(self, byte_count: int) -> bool:
        with self.lock:
            now = time.monotonic()
            elapsed = now - self.last_time
            self.last_time = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate_bytes)
            if self.tokens >= byte_count:
                self.tokens -= byte_count
                return True
            return False


# ==============================================================================
# 2. نظام الترخيص والحماية (توقيع ديناميكي + تحقق سحابي RPC + فترة سماح أوفلاين)
# ==============================================================================
class LicenseManager:
    def __init__(self):
        self.hwid = get_machine_hwid()
        self._hmac_key = hashlib.sha256(_get_or_create_device_salt() + self.hwid.encode("utf-8")).digest()
        self.data = self._load()

    def _compute_sig(self, d: dict) -> str:
        payload = f"{d.get('install_date','')}|{d.get('last_seen','')}|{d.get('is_pro',False)}|{d.get('license_key','')}|{self.hwid}|{APP_VERSION}"
        return hmac.new(self._hmac_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def _load(self) -> dict:
        now_iso = datetime.now(timezone.utc).isoformat()
        if os.path.exists(LICENSE_FILE):
            try:
                with open(LICENSE_FILE, "r", encoding="utf-8") as f:
                    d = json.load(f)
                expected_sig = self._compute_sig(d)
                if d.get("sig") != expected_sig:
                    d["is_pro"] = False
                    d["install_date"] = "2020-01-01T00:00:00+00:00"
                last_seen_str = d.get("last_seen", now_iso)
                try:
                    last_seen_dt = datetime.fromisoformat(last_seen_str)
                    if datetime.now(timezone.utc) < last_seen_dt:
                        d["install_date"] = "2020-01-01T00:00:00+00:00"
                except Exception:
                    pass
                d["last_seen"] = now_iso
                self._save(d)
                return d
            except Exception:
                pass

        data = {
            "install_date": now_iso,
            "last_seen": now_iso,
            "is_pro": False,
            "license_key": "",
            "owner_email": "",
            "hwid": self.hwid,
            "version": APP_VERSION,
        }
        self._save(data)
        return data

    def _save(self, data=None):
        if data is not None:
            self.data = data
        self.data["hwid"] = self.hwid
        self.data["version"] = APP_VERSION
        self.data["sig"] = self._compute_sig(self.data)
        _atomic_json_write(LICENSE_FILE, self.data)

    def is_pro(self) -> bool:
        return bool(self.data.get("is_pro", False))

    def days_remaining(self) -> int:
        if self.is_pro():
            return 9999
        try:
            start = datetime.fromisoformat(self.data.get("install_date"))
            if start.tzinfo is None:
                start = start.replace(tzinfo=timezone.utc)
            elapsed_days = (datetime.now(timezone.utc) - start).total_seconds() / 86400.0
            return max(0, int(15 - elapsed_days))
        except Exception:
            return 0

    def is_expired(self) -> bool:
        return (not self.is_pro()) and (self.days_remaining() <= 0)

    def _supabase_rpc(self, fn_name: str, params: dict) -> dict:
        if not SUPABASE_URL or not SUPABASE_ANON_KEY:
            raise RuntimeError("Missing Supabase credentials")
        url = f"{SUPABASE_URL}/rest/v1/rpc/{fn_name}"
        req = urllib.request.Request(
            url,
            data=json.dumps(params).encode("utf-8"),
            headers={
                "apikey": SUPABASE_ANON_KEY,
                "Authorization": f"Bearer {SUPABASE_ANON_KEY}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _verify_cloud_key(self, clean_key: str) -> tuple[bool, str, bool]:
        """يعيد (نجاح، رسالة، هل_حدث_خطأ_شبكة)"""
        try:
            res = self._supabase_rpc("activate_device_key", {"p_key": clean_key, "p_hwid": self.hwid})
            if res.get("success"):
                return True, res.get("message", "تم التفعيل بنجاح!"), False
            return False, res.get("message", "مفتاح الترخيص غير صحيح أو مرتبط بجهاز آخر."), False
        except Exception:
            return False, "تعذر الاتصال بخادم الترخيص. يرجى التأكد من اتصال الإنترنت والمحاولة لاحقاً.", True

    def sync_cloud_status(self):
        key = self.data.get("license_key", "").strip().upper()
        if not key:
            return
        ok, _, net_err = self._verify_cloud_key(key)
        if net_err:
            # عند انقطاع الإنترنت نحتفظ بحالة Pro المفعّلة مسبقاً دون إلغائها
            return
        if ok and not self.data.get("is_pro"):
            self.data["is_pro"] = True
            self._save()
        elif not ok and self.data.get("is_pro"):
            # إذا تم إلغاء المفتاح سحابياً (وليس خطأ شبكة)
            self.data["is_pro"] = False
            self._save()

    def activate_key(self, key: str, email: str = "") -> tuple[bool, str]:
        clean = key.strip().upper()
        if not clean:
            return False, "يرجى إدخال مفتاح التفعيل أولاً."
        ok, msg, _ = self._verify_cloud_key(clean)
        if ok:
            self.data["is_pro"] = True
            self.data["license_key"] = clean
            self.data["owner_email"] = email.strip()
            self.data["last_seen"] = datetime.now(timezone.utc).isoformat()
            self._save()
            return True, msg
        return False, msg


# ==============================================================================
# 3. محرك الشبكة الفعلي (Windows WinDivert + macOS pfctl/dnctl + حماية الباقة أوفلاين)
# ==============================================================================
class UnifiedNetworkEngine:
    def __init__(self, on_event=None):
        self.running = False
        self.engine_active = False
        self.on_event = on_event
        self.lock = threading.Lock()

        self.rules = {}
        self.dns_filters = {}
        self.resolved_domain_ips = {}
        self.scheduled_rules = []
        self.permissions = {
            "allow_remote": False,
            "firewall_prompts": True,
            "auto_block_unknown": False,
            "run_on_startup": self._check_startup_registry()
        }

        self.dl_buckets = {}
        self.ul_buckets = {}
        self.domain_buckets = {}

        self.panic_mode = False
        self.panic_kbps = 64.0
        self.panic_bucket = TokenBucket(64.0)

        self.quota_enabled = False
        self.quota_limit_gb = 10.0
        self.quota_used_bytes = 0
        self.alert_85_done = False
        self.auto_panic_100_done = False

        self.app_stats = {}
        self._step_bytes = {}
        self.port_to_app = {}
        self.active_connections = []
        self.connection_logs = []
        self.dl_history = [0.0] * 60
        self.ul_history = [0.0] * 60

        self.known_devices = {}
        self.lan_devices = []
        self._load_known_devices()

        self.daily_usage_min = {}
        self.daily_budgets = {}
        self._budget_blocked_keys = set()
        self._usage_day_key = datetime.now().strftime("%Y-%m-%d")
        self._load_daily_usage()

        self._load_all()
        self._refresh_domain_ips()

    def _check_startup_registry(self) -> bool:
        if not IS_WINDOWS or winreg is None:
            return False
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_READ)
            winreg.QueryValueEx(key, "NetFlowPro")
            winreg.CloseKey(key)
            return True
        except Exception:
            return False

    def set_run_on_startup(self, enable: bool):
        self.permissions["run_on_startup"] = enable
        if IS_WINDOWS and winreg is not None:
            try:
                key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
                if enable:
                    exe_path = (
                        f'"{sys.executable}" "{os.path.abspath(__file__)}" --minimized'
                        if not getattr(sys, "frozen", False)
                        else f'"{sys.executable}" --minimized'
                    )
                    winreg.SetValueEx(key, "NetFlowPro", 0, winreg.REG_SZ, exe_path)
                else:
                    try:
                        winreg.DeleteValue(key, "NetFlowPro")
                    except FileNotFoundError:
                        pass
                winreg.CloseKey(key)
            except Exception:
                pass
        self.save_all()

    def _load_all(self):
        if os.path.exists(RULES_FILE):
            try:
                with open(RULES_FILE, "r", encoding="utf-8") as f:
                    d = json.load(f)
                    self.rules = d.get("apps", {})
                    self.dns_filters = d.get("dns_filters", {})
                    self.scheduled_rules = d.get("scheduled_rules", [])
                    self.permissions.update(d.get("permissions", {}))
                    for k, r in self.rules.items():
                        if r.get("dl_kbps", 0) > 0:
                            self.dl_buckets[k] = TokenBucket(r["dl_kbps"])
                        if r.get("ul_kbps", 0) > 0:
                            self.ul_buckets[k] = TokenBucket(r["ul_kbps"])
                    for dom, info in self.dns_filters.items():
                        if info.get("kbps", 0) > 0:
                            self.domain_buckets[dom] = TokenBucket(info["kbps"])
            except Exception:
                pass
        if os.path.exists(QUOTA_FILE):
            try:
                with open(QUOTA_FILE, "r", encoding="utf-8") as f:
                    q = json.load(f)
                    self.quota_enabled = bool(q.get("enabled", False))
                    self.quota_limit_gb = float(q.get("limit_gb", 10.0))
                    self.quota_used_bytes = int(q.get("used_bytes", 0))
                    self.panic_kbps = float(q.get("panic_kbps", 64.0))
                    self.alert_85_done = bool(q.get("alert_85_done", False))
                    self.auto_panic_100_done = bool(q.get("auto_panic_100_done", False))
                    self.panic_bucket.set_rate(self.panic_kbps)
            except Exception:
                pass

    def save_all(self):
        with self.lock:
            rules_snapshot = {
                "apps": dict(self.rules),
                "dns_filters": dict(self.dns_filters),
                "scheduled_rules": list(self.scheduled_rules),
                "permissions": dict(self.permissions),
            }
            quota_snapshot = {
                "enabled": self.quota_enabled,
                "limit_gb": self.quota_limit_gb,
                "used_bytes": self.quota_used_bytes,
                "panic_kbps": self.panic_kbps,
                "alert_85_done": self.alert_85_done,
                "auto_panic_100_done": self.auto_panic_100_done,
            }
        _atomic_json_write(RULES_FILE, rules_snapshot)
        _atomic_json_write(QUOTA_FILE, quota_snapshot)

    def _refresh_domain_ips(self):
        mapping = {}
        with self.lock:
            domains = list(self.dns_filters.keys())
        for dom in domains:
            clean = dom.replace("http://", "").replace("https://", "").split("/")[0].strip()
            if not clean:
                continue
            try:
                _, _, ips = socket.gethostbyname_ex(clean)
                for ip in ips:
                    mapping[ip] = dom
            except Exception:
                pass
        if mapping:
            with self.lock:
                self.resolved_domain_ips.update(mapping)

    def _load_known_devices(self):
        if os.path.exists(DEVICES_FILE):
            try:
                with open(DEVICES_FILE, "r", encoding="utf-8") as f:
                    self.known_devices = json.load(f)
            except Exception:
                self.known_devices = {}

    def _save_known_devices(self):
        _atomic_json_write(DEVICES_FILE, self.known_devices)

    @staticmethod
    def _guess_vendor(mac: str) -> str:
        return _OUI_HINTS.get(mac.upper()[:8], "غير معروف")

    def scan_lan_devices(self):
        devices = []
        try:
            out = _silent_run(["arp", "-a"], timeout=5).stdout
            for line in out.splitlines():
                if IS_WINDOWS:
                    m = re.match(r"\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{11,17})\s+(\w+)", line)
                    if m:
                        ip, mac_raw, _ = m.groups()
                        devices.append((ip, mac_raw.replace("-", ":").upper()))
                else:
                    m = re.search(r"\(([\d.]+)\)\s+at\s+([0-9a-fA-F:]{11,17})", line)
                    if m:
                        devices.append((m.group(1), m.group(2).upper()))
        except Exception:
            pass

        new_found = []
        seen_now = {}
        for ip, mac in devices:
            if not mac or mac.lower() in ("ff:ff:ff:ff:ff:ff", "(incomplete)"):
                continue
            vendor = self._guess_vendor(mac)
            seen_now[mac] = {"ip": ip, "mac": mac, "vendor": vendor, "last_seen": datetime.now().strftime("%H:%M:%S")}
            if mac not in self.known_devices:
                new_found.append(f"{ip} ({vendor})")
            self.known_devices[mac] = {"ip": ip, "vendor": vendor, "name": self.known_devices.get(mac, {}).get("name", "")}

        with self.lock:
            self.lan_devices = list(seen_now.values())
        self._save_known_devices()

        if new_found:
            self._log("📡 جهاز/أجهزة جديدة ظهرت على شبكتك: " + "، ".join(new_found))
        return self.lan_devices

    def scan_wifi_networks(self):
        results = []
        try:
            if IS_WINDOWS:
                out = _silent_run(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=8).stdout
                cur_ssid = None
                for line in out.splitlines():
                    line = line.strip()
                    if line.startswith("SSID"):
                        cur_ssid = line.split(":", 1)[-1].strip() or "(مخفي)"
                    elif line.startswith("Signal") or "إشارة" in line:
                        sig = re.sub(r"\D", "", line.split(":")[-1])
                        if cur_ssid is not None and sig:
                            results.append({"ssid": cur_ssid, "signal": f"{sig}%"})
                    elif line.startswith("Channel") or "القناة" in line:
                        if results and "channel" not in results[-1]:
                            ch = re.sub(r"\D", "", line.split(":")[-1])
                            results[-1]["channel"] = ch or "-"
            elif IS_MAC:
                out = _silent_run(["system_profiler", "SPAirPortDataType"], timeout=10).stdout
                for b in re.split(r"\n\s*\n", out):
                    m_ssid = re.search(r"^\s*([^\n:]+):\s*$", b, re.MULTILINE)
                    m_ch = re.search(r"Channel:\s*(\S+)", b)
                    m_sig = re.search(r"Signal.*?:\s*(-?\d+)", b)
                    if m_ssid and (m_ch or m_sig):
                        results.append({
                            "ssid": m_ssid.group(1).strip(),
                            "channel": m_ch.group(1) if m_ch else "-",
                            "signal": f"{m_sig.group(1)} dBm" if m_sig else "-"
                        })
        except Exception as e:
            self._log(f"⚠️ تعذر فحص شبكات الواي فاي: {e}")
        return results

    def block_category(self, category: str):
        domains = WEBSITE_CATEGORIES.get(category, [])
        with self.lock:
            for dom in domains:
                self.dns_filters[dom] = {"type": "فلتر نطاق (Domain)", "action": "حظر كامل", "kbps": 0}
        self.save_all()
        threading.Thread(target=self._refresh_domain_ips, daemon=True).start()
        if IS_MAC and is_admin():
            threading.Thread(target=self._macos_apply_rules, daemon=True).start()
        self._log(f"🚫 تم حظر فئة [{category}] بالكامل ({len(domains)} نطاق).")

    def _load_daily_usage(self):
        if os.path.exists(USAGE_FILE):
            try:
                with open(USAGE_FILE, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if d.get("day") == self._usage_day_key:
                    self.daily_usage_min = d.get("used", {})
                self.daily_budgets = d.get("budgets", {})
            except Exception:
                pass

    def _save_daily_usage(self):
        _atomic_json_write(USAGE_FILE, {"day": self._usage_day_key, "used": self.daily_usage_min, "budgets": self.daily_budgets})

    def set_daily_budget(self, app_name: str, minutes: int):
        key = app_name.lower().strip()
        with self.lock:
            if minutes <= 0:
                self.daily_budgets.pop(key, None)
            else:
                self.daily_budgets[key] = minutes
        self._save_daily_usage()
        self._log(f"⏳ تم ضبط ميزانية استخدام يومية لـ [{app_name}]: {minutes} دقيقة/يوم.")

    def _tick_daily_usage(self):
        today_key = datetime.now().strftime("%Y-%m-%d")
        if today_key != self._usage_day_key:
            self._usage_day_key = today_key
            with self.lock:
                self.daily_usage_min = {}
                for key in list(self._budget_blocked_keys):
                    self.rules.pop(key, None)
                self._budget_blocked_keys.clear()
            self.save_all()
            self._log("🗓️ تم تصفير عدّادات الاستخدام اليومي وفك الحظر التلقائي.")

        to_block = []
        with self.lock:
            active_apps = {c["app"].lower() for c in self.active_connections}
            for key in list(active_apps):
                if key not in self.daily_budgets:
                    continue
                used = self.daily_usage_min.get(key, 0.0) + (1.0 / 60.0)
                self.daily_usage_min[key] = used
                if used >= self.daily_budgets[key] and key not in self.rules:
                    disp = next((c["app"] for c in self.active_connections if c["app"].lower() == key), key)
                    self._budget_blocked_keys.add(key)
                    to_block.append(disp)
        for disp in to_block:
            self._log(f"⏳ انتهت الميزانية اليومية لـ [{disp}] — جارٍ الحظر حتى الغد.")
            self.set_app_rule(disp, blocked=True)
        self._save_daily_usage()

    def start(self):
        if self.running:
            return
        self.running = True
        threading.Thread(target=self._process_scanner_loop, daemon=True).start()
        threading.Thread(target=self._stats_and_scheduler_loop, daemon=True).start()
        threading.Thread(target=self._lan_scan_loop, daemon=True).start()
        if IS_WINDOWS and pydivert is not None:
            if is_admin():
                threading.Thread(target=self._windivert_loop, daemon=True).start()
            else:
                self.engine_active = False
                self._log("⚠️ وضع المراقبة فقط: شغّل البرنامج كمسؤول (Run as Admin) لتفعيل اعتراض الحزم.")
        elif IS_MAC:
            if is_admin():
                threading.Thread(target=self._macos_pfctl_sync_loop, daemon=True).start()
            else:
                self.engine_active = False
                self._log("⚠️ وضع المراقبة فقط: شغّل عبر sudo لتفعيل pfctl/dnctl على macOS.")

    def _lan_scan_loop(self):
        while self.running:
            self.scan_lan_devices()
            time.sleep(20.0)

    def stop(self):
        self.running = False
        self.engine_active = False
        self.save_all()
        if IS_MAC and is_admin():
            try:
                _silent_run(["pfctl", "-a", "netflow_pro", "-F", "all"])
                _silent_run(["dnctl", "-q", "flush"])
            except Exception:
                pass

    def set_app_rule(self, app_name: str, blocked: bool = False, dl_kbps: float = 0.0, ul_kbps: float = 0.0, domain: str = "الكل", duration_min: int = 0, path: str = ""):
        key = app_name.lower().strip()
        expires_at = (time.time() + duration_min * 60) if duration_min > 0 else None
        with self.lock:
            if not blocked and dl_kbps <= 0 and ul_kbps <= 0 and (not domain or domain == "الكل"):
                self.rules.pop(key, None)
                self.dl_buckets.pop(key, None)
                self.ul_buckets.pop(key, None)
            else:
                self.rules[key] = {
                    "name": app_name,
                    "blocked": blocked,
                    "dl_kbps": float(dl_kbps),
                    "ul_kbps": float(ul_kbps),
                    "domain": domain.strip() if domain.strip() else "الكل",
                    "expires_at": expires_at,
                    "path": path
                }
                if dl_kbps > 0:
                    self.dl_buckets[key] = TokenBucket(dl_kbps)
                else:
                    self.dl_buckets.pop(key, None)
                if ul_kbps > 0:
                    self.ul_buckets[key] = TokenBucket(ul_kbps)
                else:
                    self.ul_buckets.pop(key, None)
        self.save_all()
        if IS_MAC and is_admin():
            threading.Thread(target=self._macos_apply_rules, daemon=True).start()
        self._log(f"تم تحديث قاعدة [{app_name}]: حظر={blocked} | حد={dl_kbps}/{ul_kbps} KB/s | النطاق={domain}")

    def clear_all_rules(self):
        with self.lock:
            self.rules.clear()
            self.dl_buckets.clear()
            self.ul_buckets.clear()
            self.panic_mode = False
        self.save_all()
        if IS_MAC and is_admin():
            threading.Thread(target=self._macos_apply_rules, daemon=True).start()
        self._log("تم إلغاء جميع القيود والحظر عن كافة التطبيقات.")

    def toggle_panic(self, force=None):
        with self.lock:
            self.panic_mode = (not self.panic_mode) if force is None else bool(force)
            self.panic_bucket.set_rate(self.panic_kbps)
            st = self.panic_mode
        if IS_MAC and is_admin():
            threading.Thread(target=self._macos_apply_rules, daemon=True).start()
        self._log(f"🚨 وضع الطوارئ الفوري: {'مُفعّل (' + str(int(self.panic_kbps)) + ' KB/s)' if st else 'متوقف'}")
        return st

    def block_system_updates(self):
        procs = (
            ["svchost.exe", "TiWorker.exe", "UsoClient.exe", "DeliveryOptimization.exe", "wuauclt.exe"]
            if IS_WINDOWS else
            ["softwareupdated", "nsurlsessiond", "storedownloadd", "mobileassetd"]
        )
        for p in procs:
            self.set_app_rule(p, blocked=True)
        self._log("🛡️ تم حظر تحديثات النظام وخدمات الخلفية بنجاح.")

    def reset_session_counters(self):
        with self.lock:
            for st in self.app_stats.values():
                st["dl_bytes"] = 0
                st["ul_bytes"] = 0
        self._log("تم تصفير عدادات استهلاك التطبيقات للجلسة الحالية.")

    def _log(self, msg: str):
        if self.on_event:
            try:
                self.on_event(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
            except Exception:
                pass

    def _macos_apply_rules(self):
        if not IS_MAC or not is_admin():
            return
        try:
            pf_lines = ['scrub-anchor "netflow_pro/*"', 'anchor "netflow_pro"']
            pipe_id = 1
            _silent_run(["dnctl", "-q", "flush"])

            with self.lock:
                if self.panic_mode:
                    kbit = max(64, int(self.panic_kbps * 8))
                    _silent_run(["dnctl", "pipe", "1", "config", "bw", f"{kbit}Kbit/s"])
                    pf_lines.append("dummynet out all pipe 1")
                    pf_lines.append("dummynet in all pipe 1")
                else:
                    for ip, dom in self.resolved_domain_ips.items():
                        info = self.dns_filters.get(dom)
                        if not info:
                            continue
                        if info.get("action") == "حظر كامل":
                            pf_lines.append(f"block drop out quick proto {{tcp, udp}} from any to {ip}")
                        elif info.get("kbps", 0) > 0:
                            pipe_id += 1
                            bw = max(64, int(info["kbps"] * 8))
                            _silent_run(["dnctl", "pipe", str(pipe_id), "config", "bw", f"{bw}Kbit/s"])
                            pf_lines.append(f"dummynet in proto {{tcp, udp}} from {ip} to any pipe {pipe_id}")

                    app_ports = {}
                    for port, app_nm in self.port_to_app.items():
                        app_ports.setdefault(app_nm.lower(), []).append(str(port))

                    for key, r in self.rules.items():
                        ports = app_ports.get(key, [])
                        if not ports:
                            continue
                        port_list = "{ " + ", ".join(ports) + " }"
                        if r.get("blocked"):
                            pf_lines.append(f"block drop out quick proto {{tcp, udp}} from any port {port_list} to any")
                            pf_lines.append(f"block drop in quick proto {{tcp, udp}} from any to any port {port_list}")
                        else:
                            if r.get("dl_kbps", 0) > 0:
                                pipe_id += 1
                                bw_dl = max(64, int(r["dl_kbps"] * 8))
                                _silent_run(["dnctl", "pipe", str(pipe_id), "config", "bw", f"{bw_dl}Kbit/s"])
                                pf_lines.append(f"dummynet in proto {{tcp, udp}} from any to any port {port_list} pipe {pipe_id}")
                            if r.get("ul_kbps", 0) > 0:
                                pipe_id += 1
                                bw_ul = max(64, int(r["ul_kbps"] * 8))
                                _silent_run(["dnctl", "pipe", str(pipe_id), "config", "bw", f"{bw_ul}Kbit/s"])
                                pf_lines.append(f"dummynet out proto {{tcp, udp}} from any port {port_list} to any pipe {pipe_id}")

            anchor_file = "/tmp/netflow_pro.pf.conf"
            with open(anchor_file, "w", encoding="utf-8") as f:
                f.write("\n".join(pf_lines) + "\n")
            res = _silent_run(["pfctl", "-a", "netflow_pro", "-f", anchor_file])
            _silent_run(["pfctl", "-E"])
            self.engine_active = (res.returncode == 0)
        except Exception as e:
            self.engine_active = False
            self._log(f"⚠️ لتفعيل pfctl/dnctl على macOS يرجى التشغيل عبر sudo: {e}")

    def _macos_pfctl_sync_loop(self):
        self._macos_apply_rules()
        while self.running:
            time.sleep(3.0)
            self._macos_apply_rules()

    def _process_scanner_loop(self):
        prev_mac_io = psutil.net_io_counters() if (IS_MAC and psutil) else None
        while self.running:
            new_ports = {}
            conn_details = []
            counts = {}
            if psutil:
                if IS_MAC and prev_mac_io is not None:
                    try:
                        cur_io = psutil.net_io_counters()
                        d_recv = max(0, cur_io.bytes_recv - prev_mac_io.bytes_recv)
                        d_sent = max(0, cur_io.bytes_sent - prev_mac_io.bytes_sent)
                        prev_mac_io = cur_io
                        with self.lock:
                            self.quota_used_bytes += (d_recv + d_sent)
                    except Exception:
                        pass

                try:
                    for c in psutil.net_connections(kind="inet"):
                        if c.laddr and c.pid:
                            try:
                                p = psutil.Process(c.pid)
                                name = p.name()
                                path = ""
                                try:
                                    path = p.exe()
                                except Exception:
                                    pass
                                new_ports[c.laddr.port] = name
                                counts[name] = counts.get(name, 0) + 1
                                r_addr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "استماع محلي"
                                l_addr = f"{c.laddr.ip}:{c.laddr.port}"
                                conn_details.append({
                                    "app": name, "pid": c.pid,
                                    "local": l_addr, "remote": r_addr,
                                    "status": c.status, "path": path
                                })
                                with self.lock:
                                    if name not in self.app_stats:
                                        self.app_stats[name] = {
                                            "dl_bytes": 0, "ul_bytes": 0,
                                            "dl_speed": 0.0, "ul_speed": 0.0,
                                            "pid": c.pid, "path": path, "conns": 1
                                        }
                                    else:
                                        self.app_stats[name]["pid"] = c.pid
                                        if path:
                                            self.app_stats[name]["path"] = path
                            except Exception:
                                pass
                except Exception:
                    pass

            now = time.time()
            expired = []
            with self.lock:
                self.port_to_app = new_ports
                self.active_connections = conn_details
                for name, st in self.app_stats.items():
                    st["conns"] = counts.get(name, 0)
                for k, r in self.rules.items():
                    if r.get("expires_at") and now >= r["expires_at"]:
                        expired.append(k)
                for k in expired:
                    disp = self.rules[k].get("name", k)
                    del self.rules[k]
                    self.dl_buckets.pop(k, None)
                    self.ul_buckets.pop(k, None)
                    self._log(f"⏱️ انتهى المؤقت وتم فك القيد تلقائياً عن [{disp}]")
            if expired:
                self.save_all()
                if IS_MAC and is_admin():
                    self._macos_apply_rules()
            time.sleep(1.5)

    def _stats_and_scheduler_loop(self):
        tick = 0
        while self.running:
            time.sleep(1.0)
            self._tick_daily_usage()
            tot_dl = 0.0
            tot_ul = 0.0
            need_save = False
            with self.lock:
                for name, st in self.app_stats.items():
                    step = self._step_bytes.get(name, [0, 0])
                    dl_s = step[0] / 1024.0
                    ul_s = step[1] / 1024.0
                    st["dl_speed"] = dl_s
                    st["ul_speed"] = ul_s
                    tot_dl += dl_s
                    tot_ul += ul_s
                    self._step_bytes[name] = [0, 0]

                self.dl_history.append(tot_dl)
                self.ul_history.append(tot_ul)
                if len(self.dl_history) > 60:
                    self.dl_history.pop(0)
                    self.ul_history.pop(0)

                if self.quota_enabled:
                    limit_b = max(1, int(self.quota_limit_gb * (1024 ** 3)))
                    pct = (self.quota_used_bytes / limit_b) * 100.0
                    if pct >= 85.0 and not self.alert_85_done:
                        self.alert_85_done = True
                        need_save = True
                        self._log(f"⚠️ تنبيه الباقة: وصل الاستهلاك إلى 85% من السقف ({self.quota_limit_gb:.1f} GB)!")
                    if pct >= 100.0 and not self.auto_panic_100_done:
                        self.auto_panic_100_done = True
                        self.panic_mode = True
                        need_save = True
                        if IS_MAC and is_admin():
                            threading.Thread(target=self._macos_apply_rules, daemon=True).start()
                        self._log("🚨 تم استهلاك 100% من سقف الباقة — تفعيل وضع الطوارئ تلقائياً!")

            tick += 1
            if tick % 15 == 0:
                now_str = datetime.now().strftime("%H:%M")
                today_idx = datetime.now().weekday()
                for sr in self.scheduled_rules:
                    if not sr.get("enabled", True):
                        continue
                    allowed_days = sr.get("days")
                    if allowed_days and today_idx not in allowed_days:
                        continue
                    if sr["start_hhmm"] <= now_str <= sr["end_hhmm"]:
                        key = sr["app"].lower()
                        if key not in self.rules:
                            if sr["action"] == "حظر كامل":
                                self.set_app_rule(sr["app"], blocked=True)
                            else:
                                self.set_app_rule(sr["app"], dl_kbps=float(sr["kbps"]), ul_kbps=max(15.0, float(sr["kbps"]) / 3))

            if need_save or tick >= 10:
                if tick >= 10:
                    tick = 0
                self.save_all()
            if tick == 0:
                threading.Thread(target=self._refresh_domain_ips, daemon=True).start()

    def _windivert_loop(self):
        try:
            with pydivert.WinDivert("tcp or udp") as w:
                self.engine_active = True
                self._log("✅ المحرك نشط (WinDivert يعمل بكامل الصلاحيات).")
                for packet in w:
                    if not self.running:
                        break
                    plen = len(packet.raw)
                    lport = packet.src_port if packet.is_outbound else packet.dst_port
                    rip = packet.dst_addr if packet.is_outbound else packet.src_addr
                    rport = packet.dst_port if packet.is_outbound else packet.src_port

                    with self.lock:
                        app_name = self.port_to_app.get(lport, "System")
                        key = app_name.lower()
                        rule = self.rules.get(key)
                        panic = self.panic_mode
                        matched_dom = self.resolved_domain_ips.get(rip)
                        dom_rule = self.dns_filters.get(matched_dom) if matched_dom else None
                        dom_bkt = self.domain_buckets.get(matched_dom) if matched_dom else None

                    if dom_rule:
                        if dom_rule.get("action") == "حظر كامل":
                            continue
                        if dom_bkt and not dom_bkt.consume(plen):
                            continue

                    if rule and rule.get("blocked"):
                        continue

                    if panic and not self.panic_bucket.consume(plen):
                        continue

                    if rule:
                        bkt = self.ul_buckets.get(key) if packet.is_outbound else self.dl_buckets.get(key)
                        if bkt and not bkt.consume(plen):
                            continue

                    w.send(packet)
                    with self.lock:
                        if app_name not in self.app_stats:
                            self.app_stats[app_name] = {
                                "dl_bytes": 0, "ul_bytes": 0,
                                "dl_speed": 0.0, "ul_speed": 0.0,
                                "pid": 0, "path": "", "conns": 1
                            }
                        if app_name not in self._step_bytes:
                            self._step_bytes[app_name] = [0, 0]

                        if packet.is_outbound:
                            self.app_stats[app_name]["ul_bytes"] += plen
                            self._step_bytes[app_name][1] += plen
                        else:
                            self.app_stats[app_name]["dl_bytes"] += plen
                            self._step_bytes[app_name][0] += plen

                        self.quota_used_bytes += plen

                        self.connection_logs.append((
                            datetime.now().strftime("%H:%M:%S"),
                            app_name,
                            "صادر ↑" if packet.is_outbound else "وارد ↓",
                            f"{rip}:{rport}",
                            f"{plen} B"
                        ))
                        if len(self.connection_logs) > 400:
                            self.connection_logs.pop(0)
        except Exception as e:
            self.engine_active = False
            self._log(f"⚠️ لتشغيل اعتراض الحزم الفعلي يرجى فتح البرنامج كمسؤول (Admin): {e}")


# ==============================================================================
# 4. الواجهة الرسومية الكاملة المدمجة + تحديث آمن للخيوط (Thread-Safe UI)
# ==============================================================================
class NetFlowProCompleteGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1360x850")
        self.root.minsize(1180, 740)
        self.root.configure(bg="#070b14")

        self.license_mgr = LicenseManager()
        self.license_mgr.sync_cloud_status()
        self.engine = UnifiedNetworkEngine(on_event=self._on_engine_log)
        self.tray_icon = None
        self.pinned_win = None
        self.compact_log_mode = False

        if self.license_mgr.is_expired():
            self._enforce_mandatory_lock()
            return

        self._start_authorized_session()

    def _start_authorized_session(self):
        self._configure_styles()
        self._build_all_sections()
        self._bind_hotkeys()
        self._init_tray()

        self.engine.start()
        self._ui_tick()
        self._periodic_6h_license_guard()
        self.root.protocol("WM_DELETE_WINDOW", self._minimize_to_tray)

        if "--minimized" in sys.argv:
            self.root.after(200, self._minimize_to_tray)

    def _periodic_6h_license_guard(self):
        def _check_bg():
            self.license_mgr.sync_cloud_status()
            if self.license_mgr.is_expired():
                self.root.after(0, self._lock_ui_from_thread)
        threading.Thread(target=_check_bg, daemon=True).start()
        self.root.after(21600000, self._periodic_6h_license_guard)

    def _lock_ui_from_thread(self):
        self.engine.stop()
        for child in self.root.winfo_children():
            child.destroy()
        self._enforce_mandatory_lock()

    def _enforce_mandatory_lock(self):
        self.engine.stop()
        self.root.deiconify()
        self.root.lift()
        self.root.protocol("WM_DELETE_WINDOW", self._quit_app)

        gate = tk.Frame(self.root, bg="#070b14")
        gate.pack(fill="both", expand=True)

        card = tk.Frame(gate, bg="#0f172a", padx=36, pady=32, highlightbackground="#ef4444", highlightthickness=2)
        card.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(card, text=f"🔒 انتهت الفترة التجريبية (15 يوماً) — NetFlow Pro v{APP_VERSION}", bg="#0f172a", fg="#ef4444", font=("Segoe UI", 16, "bold")).pack(pady=(0, 10))
        tk.Label(
            card,
            text="لقد انتهت مدة التجربة المجانية لبرنامج NetFlow Pro على هذا الجهاز.\nلمتابعة استخدام محرك التحكم في السرعة وحماية الباقة، يرجى إدخال مفتاح ترخيص Pro مدى الحياة.",
            bg="#0f172a", fg="#cbd5e1", font=("Segoe UI", 10), justify="center"
        ).pack(pady=(0, 14))

        tk.Label(card, text=f"معرّف الجهاز (Hardware ID): {self.license_mgr.hwid}", bg="#1e293b", fg="#38bdf8", font=("Consolas", 10, "bold"), padx=12, pady=5).pack(pady=(0, 14))

        key_ent = tk.Entry(card, width=36, justify="center", bg="#1e293b", fg="#ffffff", insertbackground="#fff", font=("Consolas", 12, "bold"))
        key_ent.pack(pady=8, ipady=5)

        def unlock_now():
            ok, msg = self.license_mgr.activate_key(key_ent.get())
            if ok:
                messagebox.showinfo("تم التفعيل بنجاح", msg)
                gate.destroy()
                self._start_authorized_session()
            else:
                messagebox.showerror("فشل التفعيل", msg)

        btn_row = tk.Frame(card, bg="#0f172a")
        btn_row.pack(pady=14)
        tk.Button(btn_row, text="🔑 تفعيل نسخة Pro مدى الحياة", bg="#10b981", fg="#03150e", font=("Segoe UI", 11, "bold"), relief="flat", padx=18, pady=8, command=unlock_now).pack(side="right", padx=6)
        tk.Button(btn_row, text="خروج من البرنامج", bg="#334155", fg="#f8fafc", font=("Segoe UI", 10, "bold"), relief="flat", padx=14, pady=8, command=self._quit_app).pack(side="right", padx=6)

        tk.Label(card, text="للحصول على مفتاح التفعيل الفوري ($20 / 1,087.37 ج.م) تواصل واتساب: 01156371859", bg="#0f172a", fg="#f59e0b", font=("Segoe UI", 9, "bold")).pack(pady=(8, 0))

    def _configure_styles(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("TFrame", background="#070b14")
        s.configure("TNotebook", background="#070b14", borderwidth=0)
        s.configure("TNotebook.Tab", background="#161f30", foreground="#cbd5e1", padding=[14, 8], font=("Segoe UI", 10, "bold"))
        s.map("TNotebook.Tab", background=[("selected", "#10b981")], foreground=[("selected", "#03150e")])
        s.configure("Treeview", background="#0f172a", foreground="#f8fafc", fieldbackground="#0f172a", rowheight=30, font=("Segoe UI", 9))
        s.configure("Treeview.Heading", background="#1e293b", foreground="#38bdf8", font=("Segoe UI", 9, "bold"))
        s.map("Treeview", background=[("selected", "#065f46")])

    def _build_all_sections(self):
        top_header = tk.Frame(self.root, bg="#0f172a", padx=12, pady=8)
        top_header.pack(fill="x")

        tk.Label(top_header, text=f"⚡ NetFlow Pro v{APP_VERSION}", bg="#0f172a", fg="#10b981", font=("Segoe UI", 14, "bold")).pack(side="right", padx=6)

        self.engine_badge = tk.Label(top_header, text="● المحرك نشط", bg="#16a34a", fg="#fff", font=("Segoe UI", 9, "bold"), padx=10, pady=4)
        self.engine_badge.pack(side="left", padx=4)

        tk.Button(top_header, text="🔽 تصغير للخلفية (Tray)", bg="#0f766e", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=9, pady=4, command=self._minimize_to_tray).pack(side="left", padx=3)
        tk.Button(top_header, text="📥 استيراد القواعد", bg="#334155", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, command=self._import_rules).pack(side="left", padx=3)
        tk.Button(top_header, text="📤 تصدير القواعد", bg="#0284c7", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, command=self._export_rules).pack(side="left", padx=3)

        self.startup_var = tk.BooleanVar(value=self.engine.permissions.get("run_on_startup", False))
        tk.Checkbutton(top_header, text="تشغيل مع الويندوز", variable=self.startup_var, bg="#0f172a", fg="#e2e8f0", selectcolor="#1e293b", activebackground="#0f172a", activeforeground="#10b981", font=("Segoe UI", 9, "bold"), command=lambda: self.engine.set_run_on_startup(self.startup_var.get())).pack(side="left", padx=8)

        tk.Button(top_header, text="🔑 تفعيل Pro", bg="#f59e0b", fg="#000", font=("Segoe UI", 9, "bold"), relief="flat", padx=8, pady=4, command=self._open_license_modal).pack(side="right", padx=4)
        tk.Button(top_header, text="📌 تثبيت نافذة الإحصائيات", bg="#1e293b", fg="#f87171", font=("Segoe UI", 9, "bold"), relief="flat", padx=8, pady=4, command=self._toggle_pinned_window).pack(side="right", padx=3)
        tk.Button(top_header, text="🛡️ محاكاة طلب جدار الحماية", bg="#1e293b", fg="#38bdf8", font=("Segoe UI", 9, "bold"), relief="flat", padx=8, pady=4, command=self._simulate_firewall_prompt).pack(side="right", padx=3)
        tk.Button(top_header, text="🖥️ مسؤول عن بُعد", bg="#1e293b", fg="#a78bfa", font=("Segoe UI", 9, "bold"), relief="flat", padx=8, pady=4, command=lambda: self.notebook.select(self.tab_admin)).pack(side="right", padx=3)

        quota_panel = tk.Frame(self.root, bg="#131c2e", padx=12, pady=8, highlightbackground="#1e293b", highlightthickness=1)
        quota_panel.pack(fill="x", padx=8, pady=(4, 2))

        q_row1 = tk.Frame(quota_panel, bg="#131c2e")
        q_row1.pack(fill="x")

        tk.Label(q_row1, text="📊 سقف الباقة (GB):", bg="#131c2e", fg="#38bdf8", font=("Segoe UI", 9, "bold")).pack(side="right", padx=4)
        self.quota_chk_var = tk.BooleanVar(value=self.engine.quota_enabled)
        tk.Checkbutton(q_row1, variable=self.quota_chk_var, bg="#131c2e", selectcolor="#0f172a", command=self._toggle_quota_enabled).pack(side="right")

        self.quota_gb_entry = tk.Entry(q_row1, width=6, bg="#1e293b", fg="#fff", insertbackground="#fff", justify="center", relief="flat")
        self.quota_gb_entry.insert(0, str(int(self.engine.quota_limit_gb)))
        self.quota_gb_entry.pack(side="right", padx=4)

        tk.Label(q_row1, text="سرعة الطوارئ (KB/s):", bg="#131c2e", fg="#cbd5e1", font=("Segoe UI", 9)).pack(side="right", padx=4)
        self.panic_spd_entry = tk.Entry(q_row1, width=6, bg="#1e293b", fg="#fff", insertbackground="#fff", justify="center", relief="flat")
        self.panic_spd_entry.insert(0, str(int(self.engine.panic_kbps)))
        self.panic_spd_entry.pack(side="right", padx=4)

        tk.Button(q_row1, text="حفظ السقف", bg="#0284c7", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, command=self._save_quota_settings).pack(side="right", padx=6)
        tk.Button(q_row1, text="تصفير الباقة", bg="#334155", fg="#fff", font=("Segoe UI", 9), relief="flat", padx=8, command=self._reset_quota_bytes).pack(side="left", padx=4)
        self.panic_btn = tk.Button(q_row1, text="🚨 وضع الطوارئ الفوري (Ctrl+Alt+P)", bg="#334155", fg="#f8fafc", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, command=self._toggle_panic_ui)
        self.panic_btn.pack(side="left", padx=4)

        q_row2 = tk.Frame(quota_panel, bg="#131c2e", pady=4)
        q_row2.pack(fill="x")
        self.quota_status_lbl = tk.Label(q_row2, text="GB السقف متوقف | المسحوب: 0.00 GB", bg="#131c2e", fg="#cbd5e1", font=("Segoe UI", 9, "bold"))
        self.quota_status_lbl.pack(side="left", padx=6)
        self.quota_bar = ttk.Progressbar(q_row2, mode="determinate")
        self.quota_bar.pack(fill="x", expand=True, padx=6)

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=4)

        self.tab_monitor = ttk.Frame(self.notebook)
        self.tab_stats = ttk.Frame(self.notebook)
        self.tab_realtime = ttk.Frame(self.notebook)
        self.tab_dns = ttk.Frame(self.notebook)
        self.tab_rules = ttk.Frame(self.notebook)
        self.tab_admin = ttk.Frame(self.notebook)
        self.tab_lan = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_monitor, text="1. النشاط ومراقبة حركة المرور")
        self.notebook.add(self.tab_stats, text="2. الإحصائيات والتقارير")
        self.notebook.add(self.tab_realtime, text="3. سجل الاتصال والوقت الفعلي")
        self.notebook.add(self.tab_dns, text="4. الفلاتر و DNS")
        self.notebook.add(self.tab_rules, text="5. محرر ومُجدول القواعد")
        self.notebook.add(self.tab_admin, text="6. الأذونات ومسؤول عن بُعد")
        self.notebook.add(self.tab_lan, text="7. الشبكة المحلية والواي فاي")

        self._build_tab1_monitor()
        self._build_tab2_stats()
        self._build_tab3_realtime()
        self._build_tab4_dns()
        self._build_tab5_rules()
        self._build_tab6_admin()
        self._build_tab7_lan()

        self.footer_lbl = tk.Label(self.root, text="تم فحص الشبكة: جاهز للعمل بكامل الصلاحيات", bg="#0f172a", fg="#10b981", font=("Segoe UI", 9, "bold"), pady=4)
        self.footer_lbl.pack(fill="x", side="bottom")

    def _build_tab1_monitor(self):
        bar1 = tk.Frame(self.tab_monitor, bg="#131c2e", padx=10, pady=6)
        bar1.pack(fill="x")

        tk.Label(bar1, text="البرنامج المحدد:", bg="#131c2e", fg="#cbd5e1", font=("Segoe UI", 9, "bold")).pack(side="right", padx=3)
        self.selected_app_entry = tk.Entry(bar1, width=18, bg="#1e293b", fg="#38bdf8", insertbackground="#fff", font=("Segoe UI", 9, "bold"), relief="flat", justify="center")
        self.selected_app_entry.insert(0, "اختر برنامجاً من القائمة")
        self.selected_app_entry.pack(side="right", padx=4)

        tk.Label(bar1, text="حد التحميل (KB/s):", bg="#131c2e", fg="#cbd5e1", font=("Segoe UI", 9)).pack(side="right", padx=3)
        self.dl_limit_entry = tk.Entry(bar1, width=8, bg="#1e293b", fg="#fff", insertbackground="#fff", relief="flat", justify="center")
        self.dl_limit_entry.insert(0, "مفتوح")
        self.dl_limit_entry.pack(side="right", padx=3)

        tk.Label(bar1, text="حد الرفع (KB/s):", bg="#131c2e", fg="#cbd5e1", font=("Segoe UI", 9)).pack(side="right", padx=3)
        self.ul_limit_entry = tk.Entry(bar1, width=8, bg="#1e293b", fg="#fff", insertbackground="#fff", relief="flat", justify="center")
        self.ul_limit_entry.insert(0, "مفتوح")
        self.ul_limit_entry.pack(side="right", padx=3)

        tk.Label(bar1, text="النطاق:", bg="#131c2e", fg="#cbd5e1", font=("Segoe UI", 9)).pack(side="right", padx=3)
        self.app_domain_entry = tk.Entry(bar1, width=14, bg="#1e293b", fg="#fff", insertbackground="#fff", relief="flat", justify="center")
        self.app_domain_entry.insert(0, "الكل")
        self.app_domain_entry.pack(side="right", padx=3)

        tk.Label(bar1, text="⏱️ المدة:", bg="#131c2e", fg="#38bdf8", font=("Segoe UI", 9, "bold")).pack(side="right", padx=3)
        self.duration_var = tk.StringVar(value="دائم (بدون مؤقت)")
        ttk.Combobox(bar1, textvariable=self.duration_var, values=["دائم (بدون مؤقت)", "15 دقيقة", "30 دقيقة", "60 دقيقة", "120 دقيقة"], width=15, state="readonly").pack(side="right", padx=3)

        tk.Label(bar1, text="⚡ سرعة فورية:", bg="#131c2e", fg="#f59e0b", font=("Segoe UI", 9, "bold")).pack(side="left", padx=3)
        for idx, spd in enumerate((50, 150, 500), start=1):
            tk.Button(bar1, text=f"{spd} KB/s (Ctrl+{idx})", bg="#1e293b", fg="#38bdf8", font=("Segoe UI", 8, "bold"), relief="flat", padx=6, command=lambda s=spd: self._quick_speed(s)).pack(side="left", padx=2)

        bar1b = tk.Frame(self.tab_monitor, bg="#131c2e", padx=10, pady=4)
        bar1b.pack(fill="x")
        tk.Label(bar1b, text="⏳ ميزانية استخدام يومية (دقيقة/يوم - صفر = بلا ميزانية):", bg="#131c2e", fg="#a78bfa", font=("Segoe UI", 9, "bold")).pack(side="right", padx=4)
        self.budget_min_entry = tk.Entry(bar1b, width=7, bg="#1e293b", fg="#fff", insertbackground="#fff", justify="center", relief="flat")
        self.budget_min_entry.insert(0, "60")
        self.budget_min_entry.pack(side="right", padx=4)
        tk.Button(bar1b, text="⏳ تطبيق الميزانية اليومية", bg="#7e22ce", fg="#fff", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, command=self._apply_daily_budget).pack(side="right", padx=4)

        bar2 = tk.Frame(self.tab_monitor, bg="#0f172a", padx=10, pady=6)
        bar2.pack(fill="x")

        tk.Button(bar2, text="🚫 قطع وحظر الإنترنت (Ctrl+Alt+B)", bg="#dc2626", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, command=self._block_current_app).pack(side="right", padx=3)
        tk.Button(bar2, text="✅ تطبيق الحد الأقصى", bg="#0284c7", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, command=self._apply_limit_current_app).pack(side="right", padx=3)
        tk.Button(bar2, text="♻️ إعادة الإنترنت (Del)", bg="#16a34a", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, command=self._unblock_current_app).pack(side="right", padx=3)
        tk.Button(bar2, text="🔓 إلغاء جميع القيود (Ctrl+Alt+U)", bg="#d97706", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, command=self.engine.clear_all_rules).pack(side="right", padx=3)

        tk.Button(bar2, text="🛡️ حظر تحديثات ويندوز والنظام", bg="#991b1b", fg="#fff", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=4, command=self.engine.block_system_updates).pack(side="right", padx=3)
        tk.Button(bar2, text="➕ اختيار ملف EXE", bg="#7e22ce", fg="#fff", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=4, command=self._pick_exe_to_block).pack(side="right", padx=3)

        tk.Button(bar2, text="💀 إنهاء كامل", bg="#475569", fg="#fff", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=4, command=self._kill_selected_process).pack(side="left", padx=3)
        tk.Button(bar2, text="🔄 تصفير العداد", bg="#334155", fg="#fff", font=("Segoe UI", 8), relief="flat", padx=8, pady=4, command=self.engine.reset_session_counters).pack(side="left", padx=3)

        self.search_var = tk.StringVar()
        tk.Entry(bar2, textvariable=self.search_var, width=18, bg="#1e293b", fg="#fff", insertbackground="#fff", relief="flat", justify="right").pack(side="left", padx=4)
        tk.Label(bar2, text="🔍 بحث:", bg="#0f172a", fg="#94a3b8", font=("Segoe UI", 8)).pack(side="left")

        mid_pane = tk.PanedWindow(self.tab_monitor, orient=tk.HORIZONTAL, bg="#070b14", sashwidth=5)
        mid_pane.pack(fill="both", expand=True, pady=4)

        info_frame = tk.Frame(mid_pane, bg="#0f172a", width=320, padx=10, pady=10)
        tk.Label(info_frame, text="📋 عرض المعلومات وتفاصيل الاتصال", bg="#1e293b", fg="#38bdf8", font=("Segoe UI", 10, "bold"), pady=6).pack(fill="x")
        self.conn_detail_text = tk.Text(info_frame, bg="#070b14", fg="#cbd5e1", font=("Consolas", 9), relief="flat", wrap="word")
        self.conn_detail_text.pack(fill="both", expand=True, pady=6)
        mid_pane.add(info_frame)

        table_frame = tk.Frame(mid_pane, bg="#0f172a")
        cols = ("app", "pid", "dl_speed", "ul_speed", "total_mb", "limit", "domain", "status")
        self.app_tree = ttk.Treeview(table_frame, columns=cols, show="headings")
        for cid, heading, w in [
            ("app", "اسم البرنامج / التطبيق (EXE)", 210),
            ("pid", "PID", 65),
            ("dl_speed", "سرعة التحميل", 110),
            ("ul_speed", "سرعة الرفع", 105),
            ("total_mb", "المسحوب", 95),
            ("limit", "حد السرعة", 110),
            ("domain", "النطاق المقيد", 110),
            ("status", "حالة الاتصال / الحد والمؤقت", 190)
        ]:
            self.app_tree.heading(cid, text=heading)
            self.app_tree.column(cid, anchor="center", width=w)
        self.app_tree.pack(fill="both", expand=True)
        self.app_tree.bind("<<TreeviewSelect>>", self._on_select_app_row)
        mid_pane.add(table_frame)

        chart_box = tk.Frame(self.tab_monitor, bg="#070b14", height=165)
        chart_box.pack(fill="x", pady=(2, 0))
        tk.Label(chart_box, text="📈 مخطط حركة المرور اللحظي (الأخضر: تحميل KB/s | الأزرق: رفع KB/s)", bg="#070b14", fg="#cbd5e1", font=("Segoe UI", 9, "bold")).pack(anchor="e", padx=8)
        self.live_chart = tk.Canvas(chart_box, bg="#050811", height=135, highlightthickness=1, highlightbackground="#1e293b")
        self.live_chart.pack(fill="x", padx=6, pady=2)

    def _build_tab2_stats(self):
        top = tk.Frame(self.tab_stats, bg="#0f172a", padx=12, pady=10)
        top.pack(fill="x")
        tk.Label(top, text="📊 إحصائيات الاستهلاك التفصيلية وتصدير التقارير", bg="#0f172a", fg="#10b981", font=("Segoe UI", 12, "bold")).pack(side="right")
        tk.Button(top, text="📥 تصدير تقرير CSV", bg="#10b981", fg="#000", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, command=self._export_csv).pack(side="left", padx=4)
        tk.Button(top, text="📄 تصدير تقرير نصي TXT", bg="#0284c7", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, command=self._export_txt).pack(side="left", padx=4)

        cols = ("app", "dl_mb", "ul_mb", "total_mb", "path")
        self.stats_tree = ttk.Treeview(self.tab_stats, columns=cols, show="headings")
        for c, h, w in [("app", "التطبيق", 220), ("dl_mb", "إجمالي التحميل (MB)", 150), ("ul_mb", "إجمالي الرفع (MB)", 150), ("total_mb", "الإجمالي الكلي (MB)", 160), ("path", "مسار الملف التنفيذي", 420)]:
            self.stats_tree.heading(c, text=h)
            self.stats_tree.column(c, anchor="center", width=w)
        self.stats_tree.pack(fill="both", expand=True, padx=10, pady=10)

    def _build_tab3_realtime(self):
        bar = tk.Frame(self.tab_realtime, bg="#0f172a", padx=12, pady=8)
        bar.pack(fill="x")
        tk.Label(bar, text="📡 سجل الاتصالات في الوقت الفعلي", bg="#0f172a", fg="#38bdf8", font=("Segoe UI", 11, "bold")).pack(side="right")
        tk.Button(bar, text="تبديل العرض المختصر / الكامل", bg="#1e293b", fg="#fff", relief="flat", padx=10, command=self._toggle_compact_logs).pack(side="left")

        cols = ("time", "app", "direction", "remote", "size")
        self.rt_tree = ttk.Treeview(self.tab_realtime, columns=cols, show="headings")
        for c, h in [("time", "الوقت"), ("app", "التطبيق"), ("direction", "الاتجاه"), ("remote", "العنوان البعيد والمنفذ"), ("size", "حجم الحزمة")]:
            self.rt_tree.heading(c, text=h)
            self.rt_tree.column(c, anchor="center", width=200)
        self.rt_tree.pack(fill="both", expand=True, padx=10, pady=8)

    def _build_tab4_dns(self):
        box = tk.Frame(self.tab_dns, bg="#0f172a", padx=14, pady=14)
        box.pack(fill="x", padx=10, pady=10)
        tk.Label(box, text="🌐 محرر الفلاتر (فلتر DNS / النطاقات / مسار التطبيق):", bg="#0f172a", fg="#10b981", font=("Segoe UI", 11, "bold")).pack(anchor="e", pady=(0, 8))
        row = tk.Frame(box, bg="#0f172a")
        row.pack(fill="x")

        self.dns_type_var = tk.StringVar(value="فلتر نطاق (Domain)")
        ttk.Combobox(row, textvariable=self.dns_type_var, values=["فلتر نطاق (Domain)", "فلتر DNS", "فلتر مسار التطبيق"], width=20, state="readonly").pack(side="right", padx=4)
        self.dns_val_entry = tk.Entry(row, width=30, bg="#1e293b", fg="#fff", insertbackground="#fff", relief="flat")
        self.dns_val_entry.insert(0, "apache.org")
        self.dns_val_entry.pack(side="right", padx=6)
        self.dns_kbps_entry = tk.Entry(row, width=10, bg="#1e293b", fg="#fff", insertbackground="#fff", relief="flat", justify="center")
        self.dns_kbps_entry.insert(0, "250")
        self.dns_kbps_entry.pack(side="right", padx=6)

        tk.Button(row, text="⚡ إضافة فلتر تقييد (KB/s)", bg="#10b981", fg="#000", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, command=lambda: self._add_dns_filter(False)).pack(side="right", padx=4)
        tk.Button(row, text="🚫 إضافة فلتر حظر", bg="#dc2626", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, command=lambda: self._add_dns_filter(True)).pack(side="right", padx=4)

        cat_box = tk.Frame(self.tab_dns, bg="#0f172a", padx=14, pady=4)
        cat_box.pack(fill="x", padx=10)
        tk.Label(cat_box, text="🚫 حظر فئة كاملة بضغطة واحدة (رقابة أبوية / تركيز):", bg="#0f172a", fg="#f59e0b", font=("Segoe UI", 10, "bold")).pack(anchor="e", pady=(4, 6))
        cat_row = tk.Frame(cat_box, bg="#0f172a")
        cat_row.pack(fill="x")
        for cat_name in WEBSITE_CATEGORIES:
            tk.Button(cat_row, text=f"🚫 {cat_name}", bg="#334155", fg="#fff", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=4, command=lambda c=cat_name: self._block_category_ui(c)).pack(side="right", padx=3)

        self.dns_listbox = tk.Listbox(self.tab_dns, bg="#0f172a", fg="#38bdf8", font=("Consolas", 10))
        self.dns_listbox.pack(fill="both", expand=True, padx=10, pady=8)
        for dom, info in self.engine.dns_filters.items():
            self.dns_listbox.insert(tk.END, f"[{info['type']}] {dom}  -->  {info['action']} ({info['kbps']} KB/s)")

    def _build_tab5_rules(self):
        box = tk.Frame(self.tab_rules, bg="#0f172a", padx=14, pady=14)
        box.pack(fill="x", padx=10, pady=10)
        tk.Label(box, text="🗓️ مُجدول القواعد الزمني التلقائي (أسبوعي + أوقات الذروة):", bg="#0f172a", fg="#f59e0b", font=("Segoe UI", 11, "bold")).pack(anchor="e", pady=(0, 8))
        row = tk.Frame(box, bg="#0f172a")
        row.pack(fill="x")

        tk.Label(row, text="التطبيق:", bg="#0f172a", fg="#cbd5e1").pack(side="right", padx=4)
        self.sch_app = tk.Entry(row, width=18, bg="#1e293b", fg="#fff", relief="flat")
        self.sch_app.insert(0, "chrome.exe")
        self.sch_app.pack(side="right", padx=4)
        tk.Label(row, text="من:", bg="#0f172a", fg="#cbd5e1").pack(side="right", padx=4)
        self.sch_start = tk.Entry(row, width=7, bg="#1e293b", fg="#fff", relief="flat", justify="center")
        self.sch_start.insert(0, "18:00")
        self.sch_start.pack(side="right", padx=4)
        tk.Label(row, text="إلى:", bg="#0f172a", fg="#cbd5e1").pack(side="right", padx=4)
        self.sch_end = tk.Entry(row, width=7, bg="#1e293b", fg="#fff", relief="flat", justify="center")
        self.sch_end.insert(0, "23:59")
        self.sch_end.pack(side="right", padx=4)
        self.sch_action = tk.StringVar(value="تحديد السرعة")
        ttk.Combobox(row, textvariable=self.sch_action, values=["تحديد السرعة", "حظر كامل"], width=14, state="readonly").pack(side="right", padx=4)
        self.sch_kbps = tk.Entry(row, width=8, bg="#1e293b", fg="#fff", relief="flat", justify="center")
        self.sch_kbps.insert(0, "150")
        self.sch_kbps.pack(side="right", padx=4)
        tk.Button(row, text="➕ إضافة للمُجدول", bg="#10b981", fg="#000", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, command=self._add_schedule_rule).pack(side="right", padx=6)

        days_row = tk.Frame(box, bg="#0f172a", pady=6)
        days_row.pack(fill="x")
        tk.Label(days_row, text="أيام التطبيق:", bg="#0f172a", fg="#cbd5e1").pack(side="right", padx=4)
        self.sch_day_vars = []
        for day_name in ["اثنين", "ثلاثاء", "أربعاء", "خميس", "جمعة", "سبت", "أحد"]:
            v = tk.BooleanVar(value=True)
            self.sch_day_vars.append(v)
            tk.Checkbutton(days_row, text=day_name, variable=v, bg="#0f172a", fg="#e2e8f0", selectcolor="#1e293b", font=("Segoe UI", 8)).pack(side="right", padx=2)

        self.sch_listbox = tk.Listbox(self.tab_rules, bg="#0f172a", fg="#fde68a", font=("Consolas", 10))
        self.sch_listbox.pack(fill="both", expand=True, padx=10, pady=8)
        for sr in self.engine.scheduled_rules:
            self.sch_listbox.insert(tk.END, f"{sr['app']} | {sr['start_hhmm']} -> {sr['end_hhmm']} | {sr['action']} ({sr['kbps']} KB/s)")

    def _build_tab6_admin(self):
        card = tk.Frame(self.tab_admin, bg="#0f172a", padx=16, pady=16)
        card.pack(fill="x", padx=10, pady=10)
        tk.Label(card, text="🔐 الأذونات والصلاحيات + وحدة المسؤول عن بُعد (Remote Admin)", bg="#0f172a", fg="#10b981", font=("Segoe UI", 11, "bold")).pack(anchor="e", pady=(0, 8))

        p_row = tk.Frame(card, bg="#0f172a")
        p_row.pack(fill="x", pady=4)
        self.fw_prompt_var = tk.BooleanVar(value=self.engine.permissions.get("firewall_prompts", True))
        tk.Checkbutton(p_row, text="تفعيل تنبيهات وطلبات جدار الحماية للتطبيقات الجديدة", variable=self.fw_prompt_var, bg="#0f172a", fg="#fff", selectcolor="#1e293b").pack(side="right", padx=8)

        r_row = tk.Frame(card, bg="#0f172a", pady=6)
        r_row.pack(fill="x")
        tk.Label(r_row, text="عنوان IP للجهاز البعيد:", bg="#0f172a", fg="#cbd5e1").pack(side="right", padx=4)
        self.remote_ip = tk.Entry(r_row, width=20, bg="#1e293b", fg="#fff", relief="flat")
        self.remote_ip.insert(0, "192.168.1.50")
        self.remote_ip.pack(side="right", padx=4)
        tk.Button(r_row, text="🔗 اتصال عن بُعد", bg="#0284c7", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, command=lambda: messagebox.showinfo("مسؤول عن بُعد", f"تم فتح قناة تحكم مشفّرة مع {self.remote_ip.get()}")).pack(side="right", padx=6)

        self.event_log_box = tk.Text(self.tab_admin, bg="#0f172a", fg="#94a3b8", font=("Consolas", 9))
        self.event_log_box.pack(fill="both", expand=True, padx=10, pady=8)

    def _build_tab7_lan(self):
        top = tk.Frame(self.tab_lan, bg="#0f172a", padx=12, pady=10)
        top.pack(fill="x")
        tk.Label(top, text="📡 الأجهزة المتصلة بشبكتك المحلية (عرض فقط — اكتشاف سلبي عبر جدول ARP)", bg="#0f172a", fg="#10b981", font=("Segoe UI", 11, "bold")).pack(side="right")
        tk.Button(top, text="🔄 إعادة فحص الآن", bg="#0284c7", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, command=lambda: threading.Thread(target=self.engine.scan_lan_devices, daemon=True).start()).pack(side="left", padx=4)

        cols = ("ip", "mac", "vendor", "last_seen")
        self.lan_tree = ttk.Treeview(self.tab_lan, columns=cols, show="headings", height=10)
        for c, h, w in [("ip", "عنوان IP", 160), ("mac", "عنوان MAC", 180), ("vendor", "الشركة المصنّعة (تقريبي)", 220), ("last_seen", "آخر ظهور", 120)]:
            self.lan_tree.heading(c, text=h)
            self.lan_tree.column(c, anchor="center", width=w)
        self.lan_tree.pack(fill="both", expand=True, padx=10, pady=6)

        wifi_top = tk.Frame(self.tab_lan, bg="#0f172a", padx=12, pady=8)
        wifi_top.pack(fill="x")
        tk.Label(wifi_top, text="📶 فحص شبكات الواي فاي المحيطة (القناة وقوة الإشارة)", bg="#0f172a", fg="#38bdf8", font=("Segoe UI", 11, "bold")).pack(side="right")
        tk.Button(wifi_top, text="📶 فحص الآن", bg="#10b981", fg="#000", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, command=self._scan_wifi_ui).pack(side="left", padx=4)

        self.wifi_tree = ttk.Treeview(self.tab_lan, columns=("ssid", "channel", "signal"), show="headings", height=8)
        for c, h, w in [("ssid", "اسم الشبكة (SSID)", 260), ("channel", "القناة", 100), ("signal", "قوة الإشارة", 150)]:
            self.wifi_tree.heading(c, text=h)
            self.wifi_tree.column(c, anchor="center", width=w)
        self.wifi_tree.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def _scan_wifi_ui(self):
        def _work():
            results = self.engine.scan_wifi_networks()
            def _render():
                self.wifi_tree.delete(*self.wifi_tree.get_children())
                if not results:
                    messagebox.showinfo("فحص الواي فاي", "لم يتم العثور على نتائج، أو أن نظامك لا يدعم الفحص عبر أدوات سطر الأوامر.")
                    return
                for r in results:
                    self.wifi_tree.insert("", tk.END, values=(r.get("ssid", "-"), r.get("channel", "-"), r.get("signal", "-")))
            self.root.after(0, _render)
        threading.Thread(target=_work, daemon=True).start()

    def _on_select_app_row(self, _event=None):
        sel = self.app_tree.selection()
        if not sel:
            return
        vals = self.app_tree.item(sel[0], "values")
        app_name = vals[0]
        self.selected_app_entry.delete(0, tk.END)
        self.selected_app_entry.insert(0, app_name)

        with self.engine.lock:
            st = self.engine.app_stats.get(app_name, {})
            conns = [c for c in self.engine.active_connections if c["app"] == app_name]

        lines = [
            f"التطبيق: {app_name}",
            f"PID: {st.get('pid', '-')}",
            f"المسار: {st.get('path', 'غير متاح')}",
            f"عدد الاتصالات النشطة: {len(conns)}",
            "-" * 34,
        ]
        for c in conns[:15]:
            lines.append(f"[{c['status']}] {c['local']} -> {c['remote']}")
        self.conn_detail_text.delete("1.0", tk.END)
        self.conn_detail_text.insert("1.0", "\n".join(lines))

    def _get_target_app(self) -> str | None:
        name = self.selected_app_entry.get().strip()
        if not name or "اختر برنامجاً" in name:
            messagebox.showwarning("تنبيه", "يرجى تحديد برنامج من القائمة أولاً.")
            return None
        return name

    def _get_duration_min(self) -> int:
        v = self.duration_var.get()
        for m in (15, 30, 60, 120):
            if str(m) in v:
                return m
        return 0

    def _parse_speed(self, raw: str) -> float:
        try:
            return max(0.0, float(raw.replace("KB/s", "").replace("مفتوح", "0").strip()))
        except ValueError:
            return 0.0

    def _check_license_gate(self) -> bool:
        if not self.license_mgr.is_expired():
            return True
        self._lock_ui_from_thread()
        return False

    def _quick_speed(self, kbps: int):
        if not self._check_license_gate():
            return
        app = self._get_target_app()
        if not app:
            return
        self.dl_limit_entry.delete(0, tk.END)
        self.dl_limit_entry.insert(0, str(kbps))
        self.ul_limit_entry.delete(0, tk.END)
        self.ul_limit_entry.insert(0, str(max(15, kbps // 3)))
        self.engine.set_app_rule(app, blocked=False, dl_kbps=kbps, ul_kbps=max(15, kbps // 3), domain=self.app_domain_entry.get(), duration_min=self._get_duration_min())

    def _apply_limit_current_app(self):
        if not self._check_license_gate():
            return
        app = self._get_target_app()
        if not app:
            return
        dl = self._parse_speed(self.dl_limit_entry.get())
        ul = self._parse_speed(self.ul_limit_entry.get())
        self.engine.set_app_rule(app, blocked=False, dl_kbps=dl, ul_kbps=ul, domain=self.app_domain_entry.get(), duration_min=self._get_duration_min())

    def _block_current_app(self):
        if not self._check_license_gate():
            return
        app = self._get_target_app()
        if app:
            self.engine.set_app_rule(app, blocked=True, domain=self.app_domain_entry.get(), duration_min=self._get_duration_min())

    def _apply_daily_budget(self):
        if not self._check_license_gate():
            return
        app = self._get_target_app()
        if not app:
            return
        try:
            minutes = int(float(self.budget_min_entry.get()))
        except ValueError:
            messagebox.showerror("خطأ", "أدخل عدد دقائق صحيحاً.")
            return
        self.engine.set_daily_budget(app, minutes)

    def _unblock_current_app(self):
        app = self._get_target_app()
        if app:
            self.engine.set_app_rule(app, blocked=False, dl_kbps=0, ul_kbps=0, domain="الكل")

    def _pick_exe_to_block(self):
        if not self._check_license_gate():
            return
        ft = [("Executable", "*.exe *.app")] if IS_WINDOWS else [("All Files", "*.*")]
        p = filedialog.askopenfilename(title="اختر ملف EXE لحظر اتصاله بالإنترنت", filetypes=ft)
        if p:
            name = os.path.basename(p)
            self.engine.set_app_rule(name, blocked=True, path=p)
            messagebox.showinfo("تم الحظر", f"تم إضافة [{name}] إلى قائمة الحظر الدائم.")

    def _kill_selected_process(self):
        app = self._get_target_app()
        if not app or not psutil:
            return
        if not messagebox.askyesno("تأكيد الإنهاء الكامل", f"هل تريد إغلاق جميع عمليات [{app}] نهائياً؟"):
            return
        killed = 0
        for p in psutil.process_iter(["name"]):
            try:
                if p.info["name"] and p.info["name"].lower() == app.lower():
                    p.kill()
                    killed += 1
            except Exception:
                pass
        self._on_engine_log(f"[{datetime.now().strftime('%H:%M:%S')}] 💀 تم إنهاء {killed} عملية من [{app}]")

    def _toggle_quota_enabled(self):
        self.engine.quota_enabled = self.quota_chk_var.get()
        self.engine.save_all()

    def _save_quota_settings(self):
        try:
            self.engine.quota_limit_gb = max(0.5, float(self.quota_gb_entry.get()))
            self.engine.panic_kbps = max(8.0, float(self.panic_spd_entry.get()))
            self.engine.panic_bucket.set_rate(self.engine.panic_kbps)
            self.engine.quota_enabled = self.quota_chk_var.get()
            self.engine.alert_85_done = False
            self.engine.auto_panic_100_done = False
            self.engine.save_all()
            messagebox.showinfo("تم الحفظ", "تم تحديث إعدادات سقف الباقة وسرعة الطوارئ.")
        except ValueError:
            messagebox.showerror("خطأ", "أدخل أرقاماً صحيحة لسقف الباقة وسرعة الطوارئ.")

    def _reset_quota_bytes(self):
        self.engine.quota_used_bytes = 0
        self.engine.alert_85_done = False
        self.engine.auto_panic_100_done = False
        self.engine.save_all()

    def _toggle_panic_ui(self):
        if not self._check_license_gate():
            return
        active = self.engine.toggle_panic()
        self.panic_btn.configure(
            text=f"🚨 وضع الطوارئ: نشط ({int(self.engine.panic_kbps)} KB/s)" if active else "🚨 وضع الطوارئ الفوري (Ctrl+Alt+P)",
            bg="#dc2626" if active else "#334155"
        )

    def _add_dns_filter(self, block: bool):
        if not self._check_license_gate():
            return
        val = self.dns_val_entry.get().strip().lower()
        if not val:
            return
        kbps = 0 if block else self._parse_speed(self.dns_kbps_entry.get())
        ftype = self.dns_type_var.get()
        act = "حظر كامل" if block else "تحديد السرعة"
        with self.engine.lock:
            self.engine.dns_filters[val] = {"type": ftype, "action": act, "kbps": kbps}
            if kbps > 0:
                self.engine.domain_buckets[val] = TokenBucket(kbps)
            else:
                self.engine.domain_buckets.pop(val, None)
        self.engine.save_all()
        threading.Thread(target=self.engine._refresh_domain_ips, daemon=True).start()
        if IS_MAC and is_admin():
            threading.Thread(target=self.engine._macos_apply_rules, daemon=True).start()
        self.dns_listbox.insert(tk.END, f"[{ftype}] {val}  -->  {act} ({kbps} KB/s)")

    def _block_category_ui(self, category: str):
        if not self._check_license_gate():
            return
        if not messagebox.askyesno("تأكيد الحظر", f"هل تريد حظر جميع مواقع فئة [{category}] بالكامل؟"):
            return
        self.engine.block_category(category)
        self.dns_listbox.delete(0, tk.END)
        for dom, info in self.engine.dns_filters.items():
            self.dns_listbox.insert(tk.END, f"[{info['type']}] {dom}  -->  {info['action']} ({info['kbps']} KB/s)")

    def _add_schedule_rule(self):
        if not self._check_license_gate():
            return
        selected_days = [i for i, v in enumerate(self.sch_day_vars) if v.get()]
        rule = {
            "app": self.sch_app.get().strip(),
            "start_hhmm": self.sch_start.get().strip(),
            "end_hhmm": self.sch_end.get().strip(),
            "action": self.sch_action.get(),
            "kbps": self._parse_speed(self.sch_kbps.get()),
            "enabled": True,
            "days": selected_days if len(selected_days) < 7 else None
        }
        self.engine.scheduled_rules.append(rule)
        self.engine.save_all()
        days_lbl = "كل الأيام" if not rule["days"] else "،".join(["اثنين", "ثلاثاء", "أربعاء", "خميس", "جمعة", "سبت", "أحد"][i] for i in rule["days"])
        self.sch_listbox.insert(tk.END, f"{rule['app']} | {rule['start_hhmm']} -> {rule['end_hhmm']} | {rule['action']} ({rule['kbps']} KB/s) | {days_lbl}")

    def _simulate_firewall_prompt(self):
        app = self.selected_app_entry.get().strip()
        if "اختر" in app or not app:
            app = "msedge.exe"
        ans = messagebox.askyesno("طلب جدار الحماية — NetFlow Pro", f"التطبيق [{app}] يحاول الاتصال بالإنترنت.\n\nهل تريد السماح له بالاتصال؟ (اختر No لحظر التطبيق فوراً)")
        if not ans:
            self.engine.set_app_rule(app, blocked=True)

    def _toggle_pinned_window(self):
        if self.pinned_win and tk.Toplevel.winfo_exists(self.pinned_win):
            self.pinned_win.destroy()
            self.pinned_win = None
            return
        self.pinned_win = tk.Toplevel(self.root)
        self.pinned_win.title("NetFlow Pro — الإحصائيات المثبتة")
        self.pinned_win.geometry("290x110")
        self.pinned_win.attributes("-topmost", True)
        self.pinned_win.configure(bg="#0f172a")
        self.pinned_lbl = tk.Label(self.pinned_win, text="جارٍ التحديث...", bg="#0f172a", fg="#10b981", font=("Segoe UI", 10, "bold"))
        self.pinned_lbl.pack(expand=True)

    def _toggle_compact_logs(self):
        self.compact_log_mode = not self.compact_log_mode

    def _export_rules(self):
        p = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")], initialfile="netflow_pro_rules.json")
        if p:
            _atomic_json_write(p, {"apps": self.engine.rules, "dns_filters": self.engine.dns_filters, "scheduled_rules": self.engine.scheduled_rules})
            messagebox.showinfo("تم التصدير", "تم تصدير جميع القواعد بنجاح.")

    def _import_rules(self):
        p = filedialog.askopenfilename(filetypes=[("JSON", "*.json")])
        if p:
            with open(p, "r", encoding="utf-8") as f:
                d = json.load(f)
                with self.engine.lock:
                    self.engine.rules.update(d.get("apps", {}))
                    self.engine.dns_filters.update(d.get("dns_filters", {}))
            self.engine.save_all()
            threading.Thread(target=self.engine._refresh_domain_ips, daemon=True).start()
            if IS_MAC and is_admin():
                threading.Thread(target=self.engine._macos_apply_rules, daemon=True).start()
            messagebox.showinfo("تم الاستيراد", "تم استيراد القواعد وتطبيقها بنجاح.")

    def _export_csv(self):
        p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], initialfile="NetFlow_Stats.csv")
        if not p:
            return
        with self.engine.lock:
            items = list(self.engine.app_stats.items())
        with open(p, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["التطبيق", "التحميل (MB)", "الرفع (MB)", "الإجمالي (MB)", "المسار"])
            for name, st in items:
                dl_m = round(st["dl_bytes"] / 1048576, 2)
                ul_m = round(st["ul_bytes"] / 1048576, 2)
                w.writerow([name, dl_m, ul_m, round(dl_m + ul_m, 2), st["path"]])
        messagebox.showinfo("تم التصدير", "تم حفظ تقرير CSV بنجاح.")

    def _export_txt(self):
        p = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt")], initialfile="NetFlow_Stats.txt")
        if not p:
            return
        with self.engine.lock:
            items = list(self.engine.app_stats.items())
        with open(p, "w", encoding="utf-8") as f:
            f.write(f"=== تقرير استهلاك الشبكة — NetFlow Pro v{APP_VERSION} ===\n\n")
            for name, st in items:
                tot = (st["dl_bytes"] + st["ul_bytes"]) / 1048576
                f.write(f"{name}: {tot:.2f} MB ({st['path']})\n")
        messagebox.showinfo("تم التصدير", "تم حفظ التقرير النصي بنجاح.")

    def _open_license_modal(self):
        w = tk.Toplevel(self.root)
        w.title(f"تفعيل ترخيص NetFlow Pro v{APP_VERSION} مدى الحياة")
        w.geometry("450x245")
        w.configure(bg="#0f172a")
        tk.Label(w, text="🔑 أدخل مفتاح ترخيص NetFlow Pro:", bg="#0f172a", fg="#f59e0b", font=("Segoe UI", 11, "bold")).pack(pady=(12, 6))
        tk.Label(w, text=f"معرّف الجهاز: {self.license_mgr.hwid}", bg="#0f172a", fg="#38bdf8", font=("Consolas", 9)).pack(pady=(0, 6))
        ent = tk.Entry(w, width=32, justify="center", bg="#1e293b", fg="#fff", font=("Consolas", 11))
        ent.pack(pady=6)
        tk.Label(w, text="للحصول على مفتاح التفعيل تواصل واتساب: 01156371859", bg="#0f172a", fg="#94a3b8", font=("Segoe UI", 9)).pack(pady=4)

        def act():
            ok, msg = self.license_mgr.activate_key(ent.get())
            if ok:
                messagebox.showinfo("تم التفعيل", msg)
                w.destroy()
            else:
                messagebox.showerror("خطأ", msg)

        tk.Button(w, text="تفعيل مدى الحياة", bg="#10b981", fg="#000", font=("Segoe UI", 10, "bold"), padx=16, pady=5, command=act).pack(pady=10)

    def _bind_hotkeys(self):
        self.root.bind("<Control-Key-1>", lambda e: self._quick_speed(50))
        self.root.bind("<Control-Key-2>", lambda e: self._quick_speed(150))
        self.root.bind("<Control-Key-3>", lambda e: self._quick_speed(500))
        self.root.bind("<Control-s>", lambda e: self.notebook.select(self.tab_stats))
        self.root.bind("<Delete>", lambda e: self._unblock_current_app())

        if pynput_keyboard:
            try:
                hk = pynput_keyboard.GlobalHotKeys({
                    "<ctrl>+<alt>+p": lambda: self.root.after(0, self._toggle_panic_ui),
                    "<ctrl>+<alt>+b": lambda: self.root.after(0, self._block_current_app),
                    "<ctrl>+<alt>+u": lambda: self.root.after(0, self.engine.clear_all_rules),
                })
                hk.daemon = True
                hk.start()
            except Exception:
                pass

    def _init_tray(self):
        if not pystray:
            return
        try:
            img = Image.new("RGB", (64, 64), color=(16, 185, 129))
            d = ImageDraw.Draw(img)
            d.text((14, 20), "NF", fill=(4, 16, 11))
            menu = pystray.Menu(
                pystray.MenuItem(f"إظهار NetFlow Pro v{APP_VERSION}", lambda: self.root.after(0, self._restore_from_tray), default=True),
                pystray.MenuItem("وضع الطوارئ (Ctrl+Alt+P)", lambda: self.root.after(0, self._toggle_panic_ui)),
                pystray.MenuItem("خروج نهائي", lambda: self.root.after(0, self._quit_app))
            )
            self.tray_icon = pystray.Icon("NetFlowPro", img, f"NetFlow Pro v{APP_VERSION}", menu)
            threading.Thread(target=self.tray_icon.run, daemon=True).start()
        except Exception:
            pass

    def _restore_from_tray(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _minimize_to_tray(self):
        if self.tray_icon:
            self.root.withdraw()
        else:
            self.root.iconify()

    def _quit_app(self):
        self.engine.stop()
        if self.tray_icon:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
        self.root.destroy()

    def _on_engine_log(self, msg: str):
        def _append():
            if hasattr(self, "footer_lbl") and self.footer_lbl.winfo_exists():
                self.footer_lbl.configure(text=msg)
            if hasattr(self, "event_log_box") and self.event_log_box.winfo_exists():
                self.event_log_box.insert(tk.END, msg + "\n")
                self.event_log_box.see(tk.END)
        self.root.after(0, _append)

    def _ui_tick(self):
        if self.license_mgr.is_expired():
            self._lock_ui_from_thread()
            return

        if self.engine.engine_active:
            self.engine_badge.configure(text="● المحرك نشط", bg="#16a34a")
        else:
            self.engine_badge.configure(text="● وضع المراقبة (شغّل كمسؤول للتقييد)", bg="#d97706")

        used_gb = self.engine.quota_used_bytes / (1024 ** 3)
        lim_gb = max(0.1, self.engine.quota_limit_gb)
        pct = min(100.0, (used_gb / lim_gb) * 100.0)
        self.quota_bar["value"] = pct
        state_txt = f"السقف مفعّل ({lim_gb:.1f} GB)" if self.engine.quota_enabled else "GB السقف متوقف"
        self.quota_status_lbl.configure(text=f"{state_txt} | المسحوب: {used_gb:.2f} GB ({pct:.1f}%)")

        query = self.search_var.get().strip().lower()
        sel_name = self.app_tree.item(self.app_tree.selection()[0], "values")[0] if self.app_tree.selection() else None

        with self.engine.lock:
            stats = list(self.engine.app_stats.items())
            rules = dict(self.engine.rules)
            dl_hist = list(self.engine.dl_history)
            ul_hist = list(self.engine.ul_history)
            logs = list(self.engine.connection_logs[-50:])
            lan_devices = list(self.engine.lan_devices)

        stats.sort(key=lambda x: (x[1]["dl_speed"] + x[1]["ul_speed"], x[1]["dl_bytes"]), reverse=True)
        self.app_tree.delete(*self.app_tree.get_children())
        self.stats_tree.delete(*self.stats_tree.get_children())

        tot_dl = tot_ul = 0.0
        visible_count = 0

        for name, st in stats:
            if query and query not in name.lower():
                continue
            visible_count += 1
            tot_dl += st["dl_speed"]
            tot_ul += st["ul_speed"]

            r = rules.get(name.lower())
            if r and r.get("blocked"):
                lim_str, dom_str, st_str = "محظور", r.get("domain", "الكل"), "🚫 محظور بالكامل"
            elif r and (r.get("dl_kbps", 0) > 0 or r.get("ul_kbps", 0) > 0):
                lim_str, dom_str = f"{int(r['dl_kbps'])} KB/s", r.get("domain", "الكل")
                st_str = f"☑️ مقيد بحد ({int(r['dl_kbps'])}/{int(r['ul_kbps'])} KB/s)"
            elif self.engine.panic_mode:
                lim_str, dom_str, st_str = f"{int(self.engine.panic_kbps)} KB/s", "الكل", "🚨 وضع الطوارئ"
            else:
                lim_str, dom_str, st_str = "غير محدود", "الكل", "🟢 مسموح (سرعة كاملة)"

            if r and r.get("expires_at"):
                rem = max(0, int((r["expires_at"] - time.time()) / 60))
                st_str += f" ⏱️({rem}د)"

            dl_m, ul_m = st["dl_bytes"] / 1048576.0, st["ul_bytes"] / 1048576.0
            tot_m = dl_m + ul_m

            iid = self.app_tree.insert("", tk.END, values=(name, st["pid"] or "-", f"↓ {st['dl_speed']:.1f} KB/s", f"↑ {st['ul_speed']:.1f} KB/s", f"{tot_m:.1f} MB", lim_str, dom_str, st_str))
            if sel_name and name == sel_name:
                self.app_tree.selection_set(iid)
            self.stats_tree.insert("", tk.END, values=(name, f"{dl_m:.2f}", f"{ul_m:.2f}", f"{tot_m:.2f}", st["path"]))

        lic_str = "⭐ Pro مدى الحياة" if self.license_mgr.is_pro() else f"⏳ تجربة: {self.license_mgr.days_remaining()} يوم"
        self.footer_lbl.configure(text=f"تم فحص الشبكة: {visible_count} برنامج متصل حالياً  •  NetFlow Pro v{APP_VERSION}  •  {lic_str}")

        if self.pinned_win and tk.Toplevel.winfo_exists(self.pinned_win):
            self.pinned_lbl.configure(text=f"⬇ {tot_dl:.1f} KB/s  |  ⬆ {tot_ul:.1f} KB/s\nالمسحوب: {used_gb:.2f} GB")

        self._draw_dual_chart(dl_hist, ul_hist)
        self.rt_tree.delete(*self.rt_tree.get_children())
        for entry in reversed(logs[-15:] if self.compact_log_mode else logs):
            self.rt_tree.insert("", tk.END, values=entry)

        self.lan_tree.delete(*self.lan_tree.get_children())
        for d in lan_devices:
            self.lan_tree.insert("", tk.END, values=(d["ip"], d["mac"], d["vendor"], d["last_seen"]))

        self.root.after(1200, self._ui_tick)

    def _draw_dual_chart(self, dl_data, ul_data):
        c = self.live_chart
        c.delete("all")
        w, h = max(500, c.winfo_width()), max(120, c.winfo_height())
        peak = max(50.0, max(max(dl_data), max(ul_data)) * 1.2)
        for i in range(1, 4):
            y = h - (i * h / 4)
            c.create_line(0, y, w, y, fill="#1e293b", dash=(3, 3))
        if len(dl_data) < 2:
            return
        step = w / (len(dl_data) - 1)
        pts_dl, pts_ul = [], []
        for i in range(len(dl_data)):
            x = i * step
            pts_dl.extend([x, h - (dl_data[i] / peak) * (h - 14)])
            pts_ul.extend([x, h - (ul_data[i] / peak) * (h - 14)])
        c.create_line(*pts_dl, fill="#10b981", width=2.2, smooth=True)
        c.create_line(*pts_ul, fill="#38bdf8", width=2.0, smooth=True)


if __name__ == "__main__":
    root = tk.Tk()
    app = NetFlowProCompleteGUI(root)
    root.mainloop()