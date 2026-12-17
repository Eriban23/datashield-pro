"""
DATASHIELD PRO - Enterprise Security Monitoring
Versión 2.5 (Completo + Simulador + Licencia 1 Año)
"""

from __future__ import annotations
import os, sys, json, time, secrets, threading, subprocess, ctypes, queue, hashlib
from pathlib import Path
from datetime import datetime, timedelta
from collections import deque
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    import winreg
except ImportError:
    winreg = None

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    AESGCM = None

APP_NAME = "DataShield Pro"
APP_VERSION = "2.5"
LOCAL = Path(os.environ.get("LOCALAPPDATA", Path.home()))
DATA_DIR = LOCAL / "DataShieldPro"
DATA_DIR.mkdir(parents=True, exist_ok=True)
INCIDENTS_FILE = DATA_DIR / "incidents.json"
LICENSE_FILE = DATA_DIR / "license.dat"
LOCK = threading.RLock()

def now(): return datetime.now().astimezone().isoformat(timespec="seconds")

def read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f: return json.load(f)
    except: return default

def write_json(path, data):
    with LOCK:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

def run_powershell(command, timeout=15):
    if os.name != "nt": return None, "Requiere Windows."
    try:
        res = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
            capture_output=True, text=True, timeout=timeout, creationflags=0x08000000)
        return (res.stdout.strip(), None) if res.returncode == 0 else (None, res.stderr.strip())
    except Exception as e: return None, str(e)

# ============================================================
# SISTEMA DE LICENCIA POR HARDWARE (1 AÑO)
# ============================================================
def obtener_hwid():
    """Obtiene un identificador único del hardware (MachineGuid)."""
    if not winreg:
        return "HWID-WINDOWS-UNKNOWN"
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        value, _ = winreg.QueryValueEx(key, "MachineGuid")
        winreg.CloseKey(key)
        return hashlib.sha256(str(value).encode()).hexdigest()[:16]
    except Exception:
        return "HWID-ERROR-1234"

def verificar_licencia_hardware():
    """Verifica si este PC tiene permiso y si la licencia no ha expirado (1 año)."""
    hwid_actual = obtener_hwid()

    if LICENSE_FILE.exists():
        try:
            contenido = LICENSE_FILE.read_text(encoding="utf-8").strip()
            if "|" in contenido:
                hwid_guardado, fecha_str = contenido.split("|")
                fecha_instalacion = datetime.strptime(fecha_str, "%Y-%m-%d").date()
                
                # 1. Verificar que sea el mismo PC
                if hwid_guardado != hwid_actual:
                    return False, "Esta licencia pertenece a otra computadora.\n\nPor favor, adquiere una licencia válida."
                
                # 2. Verificar Vencimiento (365 días)
                dias_transcurridos = (datetime.now().date() - fecha_instalacion).days
                if dias_transcurridos > 365:
                    return False, f"Tu licencia de 1 año ha expirado.\nHan pasado {dias_transcurridos} días.\n\nPor favor, contacta al desarrollador para renovarla."
                
                return True, "Licencia válida."
            else:
                return False, "El formato de la licencia es inválido."
        except Exception:
            return False, "El archivo de licencia está dañado."

    # Si no existe, se crea la licencia por primera vez
    try:
        fecha_hoy = datetime.now().strftime("%Y-%m-%d")
        nuevo_contenido = f"{hwid_actual}|{fecha_hoy}"
        LICENSE_FILE.write_text(nuevo_contenido, encoding="utf-8")
        return True, "PRIMERA_VEZ"
    except Exception as e:
        return False, f"Error al guardar la licencia: {e}"

class IncidentLogger:
    @staticmethod
    def log(level, module, description, action="Ninguna", process="N/A"):
        with LOCK:
            data = read_json(INCIDENTS_FILE, [])
            data.append({
                "fecha": now(), "nivel": level, "modulo": module,
                "descripcion": description, "accion": action, 
                "proceso": process, "estado": "PENDIENTE"
            })
            write_json(INCIDENTS_FILE, data[-500:])

class FileMonitor:
    def __init__(self, callback):
        self.callback = callback; self.folders = set(); self.snapshot = {}
        self.changes = deque(); self.running = False; self.stop_event = threading.Event()

    def add_folder(self, folder):
        self.folders.add(Path(folder).resolve()); self.snapshot = self._scan()

    def _scan(self):
        res = {}
        for folder in self.folders:
            for root, _, files in os.walk(folder):
                for f in files:
                    p = Path(root) / f
                    try: res[str(p)] = p.stat().st_mtime_ns
                    except: pass
        return res

    def _loop(self):
        while not self.stop_event.is_set():
            current = self._scan()
            created = current.keys() - self.snapshot.keys()
            modified = [k for k in current.keys() & self.snapshot.keys() if current[k] != self.snapshot[k]]
            
            ts = time.time()
            for p in list(created) + list(modified):
                self.changes.append(ts)
                ext = Path(p).suffix.lower()
                if ext in {".locked", ".encrypted", ".crypt"}:
                    self.callback("CRÍTICO", "Anti-Ransomware", f"Posible cifrado malicioso: {p}", p)
                    IncidentLogger.log("CRÍTICO", "Anti-Ransomware", f"Archivo secuestrado: {p}", "Alerta generada", "Desconocido")

            while self.changes and ts - self.changes[0] > 30: self.changes.popleft()
            if len(self.changes) > 20:
                self.callback("ALTO", "Anti-Hackeo", "Volumen inusual de cambios de archivos.", "N/A")
                self.changes.clear()
            
            self.snapshot = current
            self.stop_event.wait(5)

    def start(self):
        if not self.folders: raise RuntimeError("Selecciona una carpeta.")
        self.snapshot = self._scan(); self.stop_event.clear(); self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self.running = False; self.stop_event.set()

class DataShieldApp:
    def __init__(self):
        # BLOQUEO DE LICENCIA
        valida, mensaje = verificar_licencia_hardware()
        if not valida:
            messagebox.showerror("Licencia Inválida", mensaje)
            sys.exit()
        elif mensaje == "PRIMERA_VEZ":
            # Si es la primera vez, avisamos que se activó por 1 año
            messagebox.showinfo("Licencia Activada", "¡Bienvenido a DataShield Pro!\n\nTu licencia se ha activado correctamente y es válida por 365 días (1 año).")

        self.root = tk.Tk()
        self.root.title(f"{APP_NAME} Enterprise - v{APP_VERSION}")
        self.root.geometry("1100x700")
        self.root.configure(bg="#f0f2f5")
        
        self.events = queue.Queue()
        self.monitor = FileMonitor(self._queue_alert)
        self.status_var = tk.StringVar(value="🔴 Protección Inactiva")
        
        self._build_ui()
        self._load_incidents()
        self.root.after(500, self._process_events)

    def _build_ui(self):
        header = tk.Frame(self.root, bg="#0d47a1", height=60)
        header.pack(fill="x")
        tk.Label(header, text="🛡️ DATASHIELD PRO v2.5", bg="#0d47a1", fg="white", font=("Segoe UI", 18, "bold")).pack(side="left", padx=20, pady=10)
        
        status_frame = tk.Frame(self.root, bg="#ffffff", bd=1, relief="solid")
        status_frame.pack(fill="x", padx=10, pady=10)
        tk.Label(status_frame, textvariable=self.status_var, bg="white", fg="#333", font=("Segoe UI", 11, "bold")).pack(pady=5)

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=5)

        self.tab_monitor = ttk.Frame(self.notebook)
        self.tab_incidents = ttk.Frame(self.notebook)
        self.tab_tools = ttk.Frame(self.notebook)
        
        self.notebook.add(self.tab_monitor, text="🛡️ Escudo Activo")
        self.notebook.add(self.tab_incidents, text="📋 Historial de Incidentes")
        self.notebook.add(self.tab_tools, text="⚙️ Herramientas y Ajustes")

        self._build_monitor_tab()
        self._build_incidents_tab()
        self._build_tools_tab()

    def _build_monitor_tab(self):
        btn_frame = ttk.Frame(self.tab_monitor)
        btn_frame.pack(fill="x", padx=10, pady=5)
        
        ttk.Button(btn_frame, text="Añadir Carpeta a Proteger", command=self.add_folder).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Iniciar Escudo Automático", command=self.start_monitor).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="🧪 Simular Ataque", command=self.simulate_attack).pack(side="left", padx=5)
        
        self.log_output = tk.Text(self.tab_monitor, height=20, bg="#1e1e1e", fg="#00ff00", font=("Consolas", 9))
        self.log_output.pack(fill="both", expand=True, padx=10, pady=10)

    def _build_incidents_tab(self):
        columns = ("fecha", "nivel", "modulo", "descripcion", "accion", "proceso")
        self.tree = ttk.Treeview(self.tab_incidents, columns=columns, show="headings")
        
        for col in columns:
            self.tree.heading(col, text=col.capitalize())
            self.tree.column(col, width=150)
            
        self.tree.pack(fill="both", expand=True, padx=10, pady=10)
        
        btn_frame = ttk.Frame(self.tab_incidents)
        btn_frame.pack(fill="x", padx=10, pady=5)
        
        ttk.Button(btn_frame, text="Actualizar Historial", command=self._load_incidents).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Matar Proceso Sospechoso", command=self.kill_process).pack(side="left", padx=5)

    def _build_tools_tab(self):
        ttk.Label(self.tab_tools, text="Configuración del Sistema", font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=10, pady=10)
        ttk.Button(self.tab_tools, text="Iniciar con Windows (Auto-Arranque)", command=self.setup_autostart).pack(anchor="w", padx=10, pady=5)
        ttk.Button(self.tab_tools, text="Ejecutar Auditoría de Red y Puertos", command=self.run_audit).pack(anchor="w", padx=10, pady=5)
        self.audit_output = tk.Text(self.tab_tools, height=10, bg="#1e1e1e", fg="#00ff00", font=("Consolas", 9))
        self.audit_output.pack(fill="both", expand=True, padx=10, pady=10)

    def _queue_alert(self, level, module, msg, path):
        self.events.put(("alert", {"level": level, "module": module, "msg": msg, "path": path}))

    def _process_events(self):
        try:
            while True:
                ev, data = self.events.get_nowait()
                if ev == "alert":
                    log = f"[{data['level']}] {data['module']}: {data['msg']}\n"
                    self.log_output.insert("end", log); self.log_output.see("end")
                    self.status_var.set(f"⚠️ ALERTA: {data['msg'][:50]}...")
                    
                    if data['level'] == "CRÍTICO":
                        self.root.lift()
                        self.root.attributes('-topmost', True)
                        messagebox.showwarning("🚨 ALERTA DE SEGURIDAD", f"{data['msg']}\n\nRevisa el historial de incidentes.", parent=self.root)
                        self.root.attributes('-topmost', False)
                        self._load_incidents()
        except queue.Empty: pass
        self.root.after(500, self._process_events)

    def _load_incidents(self):
        for item in self.tree.get_children(): self.tree.delete(item)
        for inc in reversed(read_json(INCIDENTS_FILE, [])):
            self.tree.insert("", "end", values=(
                inc.get("fecha"), inc.get("nivel"), inc.get("modulo"), 
                inc.get("descripcion"), inc.get("accion"), inc.get("proceso", "N/A")
            ))

    def kill_process(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Atención", "Selecciona un incidente de la lista.")
            return

        item = self.tree.item(selected[0])
        incident_desc = item['values'][3]
        
        if not messagebox.askyesno("Confirmar Acción", f"¿Estás seguro de que deseas bloquear el proceso asociado a:\n\n{incident_desc}\n\nEsta acción cerrará el programa sospechoso."):
            return

        try:
            path = Path(incident_desc.split(": ")[-1])
            process_name = path.name
            subprocess.run(["taskkill", "/F", "/IM", process_name], check=True, capture_output=True)
            messagebox.showinfo("Proceso Bloqueado", f"Se intentó cerrar el proceso: {process_name}")
            IncidentLogger.log("INFO", "Anti-Hackeo", f"Proceso {process_name} bloqueado por el usuario.", "Proceso terminado", process_name)
            self._load_incidents()
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo cerrar el proceso. Asegúrate de ejecutar como Administrador.\n{e}")

    def add_folder(self):
        folder = filedialog.askdirectory()
        if folder: 
            self.monitor.add_folder(folder)
            self.log_output.insert("end", f"[INFO] Carpeta añadida a la protección: {folder}\n")

    def start_monitor(self):
        if not self.monitor.folders:
            messagebox.showwarning("Atención", "Primero debes hacer clic en 'Añadir Carpeta a Proteger' y seleccionar una carpeta.")
            return
        try:
            self.monitor.start()
            self.status_var.set("🟢 Protección Activa - Monitoreando Archivos")
            self.log_output.insert("end", "[INFO] Escudo activado correctamente.\n")
        except Exception as e: 
            messagebox.showerror("Error", str(e))

    def simulate_attack(self):
        if not self.monitor.folders:
            messagebox.showwarning("Atención", "Primero debes añadir una carpeta.")
            return
        folder = list(self.monitor.folders)[0]
        test_file = Path(folder) / "test_ataque.locked"
        try:
            test_file.write_text("Simulación de ransomware", encoding="utf-8")
            self.log_output.insert("end", f"[INFO] Archivo de prueba creado: {test_file}\n")
            self.log_output.see("end")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo crear el archivo de prueba: {e}")

    def setup_autostart(self):
        exe_path = sys.executable
        cmd = f'reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v DataShieldPro /t REG_SZ /d "{exe_path}" /f'
        out, err = run_powershell(cmd)
        if err: messagebox.showerror("Error", "No se pudo activar el inicio automático.")
        else: messagebox.showinfo("Éxito", "DataShield Pro se iniciará automáticamente con Windows.")

    def run_audit(self):
        self.audit_output.insert("end", "[INFO] Auditando puertos...\n")
        def worker():
            out, _ = run_powershell("Get-NetTCPConnection -State Listen | Select-Object -First 10 LocalPort | ConvertTo-Json -Compress")
            if out: self.audit_output.insert("end", f"Puertos: {out}\n")
        threading.Thread(target=worker, daemon=True).start()

    def run(self): self.root.mainloop()

if __name__ == "__main__":
    app = DataShieldApp()
    app.run()