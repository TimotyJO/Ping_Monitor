#!/usr/bin/env python3

from __future__ import annotations
import os
import time
import csv
import math
import socket
import subprocess
import platform
import threading
import ipaddress
import queue
from datetime import datetime, date
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

# Optional libraries
try:
    import requests
    HAVE_REQ = True
except Exception:
    requests = None
    HAVE_REQ = False

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    OPENPYXL_OK = True
except Exception:
    OPENPYXL_OK = False

# GUI
try:
    import tkinter as tk
    from tkinter import ttk, messagebox
    TK_OK = True
except Exception:
    TK_OK = False

# ---------------- Config ----------------
APP_TITLE = "Ping Monitor Pro v3.4.1"
INTERVAL = 5
SLOW_THRESHOLD_MS = 500.0
DYNAMIC_IP_ENDPOINT = "https://ifconfig.me"
DYNAMIC_IP_REFRESH_SEC = 60

LOGS_DIR = Path("logs")
LOGS_DIR.mkdir(parents=True, exist_ok=True)

# Groups (edit if needed)
GROUPS: Dict[str, List[str]] = {
    "Mikrotik": ["192.168.8.8", "192.168.9.1", "192.168.11.1"],
    "All Domain": ["webmail.mitraskon.com", "webmail.mitralindo.com", "webmail.trekons.com"]
}

# ---------------- Helpers ----------------
def now() -> datetime:
    return datetime.now()

def now_str() -> str:
    return now().strftime("%Y-%m-%d %H:%M:%S")

def today_summary_filename() -> Path:
    return LOGS_DIR / f"summary_{date.today().isoformat()}.xlsx"

# ---------- EVENT LOG (in-memory) ----------
# We no longer write the incremental CSV files.
# We keep events in-memory and export them into the Excel summary on close.
EVENTS: List[Tuple[str, str, float, str]] = []
# Each event: (timestamp_str, target, status, note) - latency kept as float in status entries if needed

def record_event(target: str, status: str, latency: float = 0.0, note: str = "") -> None:
    """Store event in memory. We will export these to Excel on close."""
    EVENTS.append((now_str(), target, status, f"{latency:.0f}", note))

# keep a noop ensure_log_header for compatibility with older code calls
def ensure_log_header() -> None:
    return

# ---------------- Network checks ----------------
def is_ip(addr: str) -> bool:
    try:
        ipaddress.ip_address(addr)
        return True
    except Exception:
        return False

def ping_one(host: str, timeout: int = 4) -> Tuple[str, float]:
    param = "-n" if platform.system().lower() == "windows" else "-c"
    try:
        kwargs = {}
        if platform.system().lower() == "windows":
            try:
                si = subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                si.wShowWindow = 0
                kwargs["startupinfo"] = si
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            except Exception:
                pass
        p = subprocess.run(
            ["ping", param, "1", host],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, **kwargs
        )
        out = (p.stdout or "").lower()
        if "ttl=" in out:
            import re
            m = re.search(r"time[=<]\s*([\d\.]+)", out)
            latency = float(m.group(1)) if m else 0.0
            if "0% packet loss" in out or "lost = 0" in out:
                return "UP", latency
            return "WARNING", latency
        return "DOWN", 0.0
    except Exception:
        return "DOWN", 0.0

def try_http(host_or_url: str, timeout: float = 4.0) -> Tuple[bool, float]:
    if not HAVE_REQ:
        return False, 0.0
    headers = {"User-Agent": "PingMonitorPro/3.4.1"}
    url = host_or_url
    if not (url.startswith("http://") or url.startswith("https://")):
        url = "https://" + host_or_url
    try:
        r = requests.get(url, timeout=timeout, headers=headers, verify=False, allow_redirects=True)
        latency = (r.elapsed.total_seconds() * 1000) if hasattr(r, "elapsed") else 0.0
        if r.status_code in (200,301,302,403):
            return True, round(latency,2)
        return False, round(latency,2)
    except requests.exceptions.SSLError:
        return True, 0.0
    except Exception:
        return False, 0.0

def check_host(host: str) -> Tuple[str, float]:
    if is_ip(host):
        return ping_one(host)
    if HAVE_REQ:
        candidates = []
        if host.startswith("webmail."):
            candidates = [f"https://{host}", f"http://{host}"]
        else:
            candidates = [f"https://{host}", f"http://{host}", f"https://webmail.{host}", f"http://webmail.{host}"]
        for c in candidates:
            ok, lat = try_http(c)
            if ok:
                return "UP", lat
    try:
        ip = socket.gethostbyname(host)
        return ping_one(ip)
    except Exception:
        return "DOWN", 0.0

# ---------------- Aggregation ----------------
def aggregate_group(results: List[Tuple[str,float]]) -> Tuple[str,float]:
    if not results:
        return "DOWN", 0.0
    statuses = [s for s,_ in results]
    lats = [l for _,l in results]
    maxlat = max(lats) if lats else 0.0
    if all(s == "DOWN" for s in statuses):
        return "DOWN", 0.0
    if any(s == "WARNING" for s in statuses) or maxlat >= SLOW_THRESHOLD_MS:
        return "SLOW", maxlat
    return "UP", maxlat

# ---------------- State ----------------
class SegmentState:
    def __init__(self, group: str, seg: str):
        self.group = group
        self.seg = seg
        self.last_status: str = "INIT"
        self.last_latency: float = 0.0

class GroupData:
    def __init__(self, name: str, hosts: List[str]):
        self.name = name
        self.hosts = hosts
        self.down_open: bool = False
        self.down_start_ts: Optional[datetime] = None
        self.total_down_seconds_today: int = 0
        self.last_down_time: Optional[str] = None
        self.down_count_today: int = 0
        self.last_aggregated_status: str = "INIT"

# ---------------- Worker ----------------
class MonitorWorker:
    def __init__(self, groups_config: Dict[str, List[str]], interval: int = INTERVAL):
        self.segments: Dict[Tuple[str,str], SegmentState] = {}
        for g, segs in groups_config.items():
            for s in segs:
                self.segments[(g,s)] = SegmentState(g, s)
        self.groups_data: Dict[str, GroupData] = {g: GroupData(g, hosts[:]) for g, hosts in groups_config.items()}
        self.interval = interval
        self._stop = threading.Event()
        self.lock = threading.Lock()
        self.queue: "queue.Queue[Tuple[str,str,float]]" = queue.Queue()
        self.dynamic_ip: Optional[str] = None
        self.last_dynamic_ts = 0.0
        self.executor = ThreadPoolExecutor(max_workers=min(12, max(2, len(self.segments))))
    def start(self):
        t = threading.Thread(target=self._loop, daemon=True)
        t.start()
    def stop(self):
        self._stop.set()
        try:
            self.executor.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
    def _fetch_dynamic_ip(self):
        if not HAVE_REQ:
            self.last_dynamic_ts = time.time()
            return
        try:
            r = requests.get(DYNAMIC_IP_ENDPOINT, timeout=6)
            txt = r.text.strip()
            import re
            m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", txt)
            ip = m.group(1) if m else txt
            if ip and ip != self.dynamic_ip:
                self.dynamic_ip = ip
                # record event in memory (no CSV)
                record_event("DynamicIP", "INFO", 0.0, f"PublicIP:{ip}")
            self.last_dynamic_ts = time.time()
        except Exception:
            self.last_dynamic_ts = time.time()
    def _check_segment(self, group: str, seg: str):
        try:
            st, lat = check_host(seg)
        except Exception:
            st, lat = "DOWN", 0.0
        seg_state = self.segments.get((group,seg))
        if seg_state:
            seg_state.last_status = st
            seg_state.last_latency = lat
        return st, lat
    def _aggregate_group(self, group: str) -> Tuple[str,float]:
        hosts = self.groups_data[group].hosts
        results = []
        for h in hosts:
            s = self.segments.get((group,h))
            if s:
                results.append((s.last_status, s.last_latency))
            else:
                results.append(("DOWN", 0.0))
        return aggregate_group(results)
    def _loop(self):
        while not self._stop.is_set():
            start = time.time()
            if time.time() - self.last_dynamic_ts > DYNAMIC_IP_REFRESH_SEC:
                self._fetch_dynamic_ip()
            futures = {}
            for (g,s) in list(self.segments.keys()):
                futures[self.executor.submit(self._check_segment, g, s)] = (g,s)
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception:
                    pass
            for g in list(self.groups_data.keys()):
                grp_status, grp_lat = self._aggregate_group(g)
                self.queue.put((g, grp_status, float(grp_lat)))
            elapsed = time.time() - start
            to_sleep = max(0.5, self.interval - elapsed)
            slept = 0.0
            while slept < to_sleep:
                if self._stop.is_set():
                    break
                time.sleep(0.5)
                slept += 0.5

# ---------------- GUI ----------------
if TK_OK:
    class App(tk.Tk):
        def __init__(self, worker: MonitorWorker):
            super().__init__()
            self.worker = worker
            self.title(APP_TITLE)
            self.geometry("760x215")
            self.resizable(False, False)
            self.style = ttk.Style(self)
            try:
                self.style.theme_use("clam")
            except Exception:
                pass
            # header center
            header = ttk.Frame(self)
            header.pack(fill="x", padx=8, pady=(8,4))
            ttk.Label(header, text=APP_TITLE, font=("Segoe UI", 13, "bold")).pack()
            # table
            cols = ("name","status","latency","downtime_min","last_down")
            self.tree = ttk.Treeview(self, columns=cols, show="headings", height=len(worker.groups_data))
            self.tree.heading("name", text="Name")
            self.tree.heading("status", text="Status")
            self.tree.heading("latency", text="Latency (ms)")
            self.tree.heading("downtime_min", text="Downtime (min)")
            self.tree.heading("last_down", text="Last Down Time")
            self.tree.column("name", width=260, anchor="w")
            self.tree.column("status", width=110, anchor="center")
            self.tree.column("latency", width=110, anchor="center")
            self.tree.column("downtime_min", width=110, anchor="center")
            self.tree.column("last_down", width=120, anchor="center")
            self.tree.pack(padx=12, pady=2, fill="x")
            # rows
            self.row_map: Dict[str,str] = {}
            for g in worker.groups_data.keys():
                iid = self.tree.insert("", "end", values=(g, "INIT", "-", "0", "-"))
                self.row_map[g] = iid
            # dynamic ip label left
            self.dynamic_var = tk.StringVar(value="Dynamic IP: (checking...)")
            dyn_lbl = ttk.Label(self, textvariable=self.dynamic_var, anchor="w")
            dyn_lbl.pack(fill="x", padx=12, pady=(6,0))
            # small spacer
            ttk.Frame(self, height=4).pack()
            # copyright centered at bottom (separate frame)
            bottom = ttk.Frame(self)
            bottom.pack(side="bottom", fill="x", padx=12, pady=(0,6))
            copy_lbl = ttk.Label(bottom, text="© Jemi Oktavian", foreground="#444444", font=("Segoe UI", 9))
            copy_lbl.pack(side="bottom")
            ensure_log_header()  # noop now
            # start worker
            self.worker.start()
            # schedule queue processing and UI refresh
            self.after(300, self._process_queue)
            self.after(2000, self._refresh_ui_periodic)
            self.protocol("WM_DELETE_WINDOW", self._on_close)
        def _process_queue(self):
            try:
                while True:
                    g, status, latency = self.worker.queue.get_nowait()
                    self._handle_group_update(g, status, latency)
            except queue.Empty:
                pass
            self.after(300, self._process_queue)
        def _handle_group_update(self, group: str, status: str, latency: float):
            with self.worker.lock:
                gd = self.worker.groups_data[group]
                prev = gd.last_aggregated_status
                gd.last_aggregated_status = status
                if prev != "DOWN" and status == "DOWN":
                    gd.down_open = True
                    gd.down_start_ts = datetime.now()
                    gd.down_count_today += 1
                    gd.last_down_time = gd.down_start_ts.strftime("%H:%M")
                    # record event in memory (no CSV)
                    record_event(group, "DOWN", 0.0, "Down started")
                if gd.down_open and status != "DOWN":
                    if gd.down_start_ts:
                        delta = (datetime.now() - gd.down_start_ts).total_seconds()
                        gd.total_down_seconds_today += int(delta)
                        mins = math.ceil(delta/60)
                        record_event(group, "UP", latency, f"Recovered after {mins} min")
                    gd.down_open = False
                    gd.down_start_ts = None
                if prev != "SLOW" and status == "SLOW":
                    record_event(group, "SLOW", latency, "Latency >= threshold")
                self._update_row_ui(group)
        def _update_row_ui(self, group: str):
            gd = self.worker.groups_data[group]
            iid = self.row_map.get(group)
            if not iid:
                return
            status = gd.last_aggregated_status
            mins = int(math.ceil(gd.total_down_seconds_today/60)) if gd.total_down_seconds_today>0 else 0
            if gd.down_open and gd.down_start_ts:
                mins += int(math.ceil((datetime.now() - gd.down_start_ts).total_seconds()/60))
            last = gd.last_down_time or "-"
            # async compute displayed latency (max of segment latencies)
            def compute_latency():
                maxlat = 0.0; any_up = False
                for h in gd.hosts:
                    s = self.worker.segments.get((group,h))
                    if s:
                        st = s.last_status; lat = s.last_latency
                    else:
                        st, lat = check_host(h)
                    if st != "DOWN": any_up = True
                    if lat and lat > maxlat: maxlat = lat
                lat_display = f"{maxlat:.0f}" if any_up else "-"
                self.after(0, lambda: self.tree.set(iid, "latency", lat_display))
            threading.Thread(target=compute_latency, daemon=True).start()
            self.tree.item(iid, values=(group, status, "-", str(mins), last))
            color = "black"
            if status == "UP": color = "#16a34a"
            elif status == "SLOW": color = "#f59e0b"
            elif status == "DOWN": color = "#ef4444"
            self.tree.tag_configure(group, foreground=color)
            self.tree.item(iid, tags=(group,))
        def _refresh_ui_periodic(self):
            with self.worker.lock:
                for g in list(self.worker.groups_data.keys()):
                    self._update_row_ui(g)
                dip = self.worker.dynamic_ip or "(n/a)"
                self.dynamic_var.set(f"Dynamic IP: {dip}")
            self.after(2000, self._refresh_ui_periodic)
        def _on_close(self):
            try:
                self.worker.stop()
            except Exception:
                pass
            try:
                export_summary(self.worker)
            except Exception as e:
                try:
                    messagebox.showwarning("Export Failed", f"Export summary failed: {e}")
                except Exception:
                    pass
            self.destroy()

# ---------------- Export summary (no CSV writes) ----------------
def export_summary(worker: MonitorWorker) -> None:
    """
    Export two things into one Excel file:
      - Sheet 'Summary' : per-segment rows (Group only on first row per group)
      - Sheet 'Events'  : chronological event log (timestamp, target, status, latency, note)
    CSV write is intentionally disabled in this release (we do not create 'YYYY-MM-DD.csv').
    """
    summary_file = today_summary_filename()
    # prepare rows for summary per-segment (no merged cells)
    rows = []
    with worker.lock:
        for gname, gd in worker.groups_data.items():
            mins = int(math.ceil(gd.total_down_seconds_today/60)) if gd.total_down_seconds_today>0 else 0
            if gd.down_open and gd.down_start_ts:
                mins += int(math.ceil((datetime.now() - gd.down_start_ts).total_seconds()/60))
            for idx, seg in enumerate(gd.hosts):
                group_cell = gname if idx == 0 else ""
                rows.append({
                    "Group": group_cell,
                    "Segmen": seg,
                    "TotalDownMin": mins if idx == 0 else "",
                    "DownCount": gd.down_count_today if idx == 0 else "",
                    "LastDown": gd.last_down_time or "" if idx == 0 else "",
                    "Status": gd.last_aggregated_status
                })
    # write Excel if openpyxl available
    if OPENPYXL_OK:
        wb = Workbook()
        # Summary sheet
        ws = wb.active
        ws.title = "Summary"
        headers = ["Group", "Segmen", "Total Down (min)", "Down Count", "Last Down Time", "Status"]
        ws.append(headers)
        hdr_font = Font(bold=True)
        for c in range(1, len(headers)+1):
            cell = ws.cell(row=1, column=c)
            cell.font = hdr_font
            cell.alignment = Alignment(horizontal="center")
            cell.fill = PatternFill(start_color="EFEFEF", end_color="EFEFEF", fill_type="solid")
        thin = Side(border_style="thin", color="DDDDDD")
        for r_idx, r in enumerate(rows, start=2):
            ws.cell(row=r_idx, column=1, value=r["Group"])
            ws.cell(row=r_idx, column=2, value=r["Segmen"])
            ws.cell(row=r_idx, column=3, value=r["TotalDownMin"])
            ws.cell(row=r_idx, column=4, value=r["DownCount"])
            ws.cell(row=r_idx, column=5, value=r["LastDown"])
            st_cell = ws.cell(row=r_idx, column=6, value=r["Status"])
            st = r["Status"]
            if st == "UP":
                st_cell.fill = PatternFill(start_color="C6F6D5", end_color="C6F6D5", fill_type="solid")
            elif st == "SLOW":
                st_cell.fill = PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid")
            elif st == "DOWN":
                st_cell.fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")
            st_cell.alignment = Alignment(horizontal="center")
            for c in range(1, 7):
                ws.cell(row=r_idx, column=c).border = Border(left=thin, right=thin, top=thin, bottom=thin)
        # autosize columns
        for col in ws.columns:
            max_len = 0
            col_letter = col[0].column_letter
            for cell in col:
                v = cell.value if cell.value is not None else ""
                max_len = max(max_len, len(str(v)))
            ws.column_dimensions[col_letter].width = max(12, max_len + 2)
        # Events sheet
        ws2 = wb.create_sheet(title="Events")
        ws2.append(["Timestamp", "Target", "Status", "Latency(ms)", "Note"])
        for ev in EVENTS:
            # EVENTS items: (timestamp, target, status, latency_str, note)
            ts, target, status, latency_str, note = ev
            ws2.append([ts, target, status, latency_str, note])
        # autosize events columns
        for col in ws2.columns:
            max_len = 0
            col_letter = col[0].column_letter
            for cell in col:
                v = cell.value if cell.value is not None else ""
                max_len = max(max_len, len(str(v)))
            ws2.column_dimensions[col_letter].width = max(12, max_len + 2)
        # save
        wb.save(summary_file)
    else:
        # fallback: save only summary CSV (not creating daily event CSVs) - single summary CSV as fallback
        fn = LOGS_DIR / f"summary_{date.today().isoformat()}.csv"
        with open(fn, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Group", "Segmen", "Total Down (min)", "Down Count", "Last Down Time", "Status"])
            for r in rows:
                w.writerow([r["Group"], r["Segmen"], r["TotalDownMin"], r["DownCount"], r["LastDown"], r["Status"]])
        # Also write events to a separate CSV (events_summary_YYYY-MM-DD.csv)
        ev_fn = LOGS_DIR / f"events_{date.today().isoformat()}.csv"
        with open(ev_fn, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Timestamp", "Target", "Status", "Latency(ms)", "Note"])
            for ev in EVENTS:
                ts, target, status, latency_str, note = ev
                w.writerow([ts, target, status, latency_str, note])

# ---------------- Entrypoint ----------------
def main():
    # No CSV header creation anymore
    worker = MonitorWorker(GROUPS, INTERVAL)
    if TK_OK:
        app = App(worker)
        app.mainloop()
    else:
        worker.start()
        try:
            while True:
                time.sleep(5)
        except KeyboardInterrupt:
            worker.stop()
            export_summary(worker)
# ---------------- Optional Tray Integration (v3.5 Addon, with app.ico) ----------------
try:
    import pystray
    from PIL import Image
    TRAY_OK = True
except Exception:
    TRAY_OK = False

if TK_OK and TRAY_OK:
    def setup_tray(app, worker):
        """Setup tray icon (runs in a daemon thread)."""
        # Gunakan ikon kustom app.ico (harus ada di folder yang sama)
        icon_path = Path(__file__).with_name("app.ico")
        if icon_path.exists():
            image = Image.open(icon_path)
        else:
            # fallback default biru
            from PIL import ImageDraw
            image = Image.new("RGB", (64, 64), (40, 100, 200))
            draw = ImageDraw.Draw(image)
            draw.rectangle((16, 16, 48, 48), fill=(255, 255, 255))

        def on_show(icon, item):
            app.after(0, app.deiconify)

        def on_hide(icon, item):
            app.after(0, app.withdraw)

        def on_exit(icon, item):
            try:
                worker.stop()
                export_summary(worker)
            except Exception:
                pass
            icon.stop()
            app.after(0, app.destroy)

        menu = pystray.Menu(
            pystray.MenuItem("Show Window", on_show),
            pystray.MenuItem("Hide Window", on_hide),
            pystray.MenuItem("Exit Program", on_exit)
        )
        icon = pystray.Icon("PingMonitorPro", image, APP_TITLE, menu)
        threading.Thread(target=icon.run, daemon=True).start()

    # Patch App class behavior
    orig_init = App.__init__
    def new_init(self, worker):
        orig_init(self, worker)
        threading.Thread(target=setup_tray, args=(self, worker), daemon=True).start()
        # Klik X → sembunyikan saja, bukan keluar
        def custom_close():
            self.withdraw()
        self.protocol("WM_DELETE_WINDOW", custom_close)
    App.__init__ = new_init


if __name__ == "__main__":
    main()
