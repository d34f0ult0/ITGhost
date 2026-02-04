import os
import sys
import time
import socket
import threading
import requests
import psutil
import platform
import signal
import json
from datetime import datetime
from queue import Queue
from fpdf import FPDF
from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
from rich.align import Align
from rich.syntax import Syntax

# --- CONFIGURAZIONE E COSTANTI ---
VERSION = "3.0.0-Enterprise"
AUTHOR = "Ghost_Security"
DEFAULT_TARGET = "127.0.0.1"
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 8080]

# --- GESTORE DELLO STATO (SINGLETON) ---
class AppState:
    def __init__(self):
        self.logs = []
        self.open_ports = []
        self.web_headers = {}
        self.is_scanning = False
        self.scan_progress = 0
        self.target = DEFAULT_TARGET
        self.start_time = datetime.now()
        self.lock = threading.Lock()

    def add_log(self, msg, level="INFO"):
        t = datetime.now().strftime("%H:%M:%S")
        color = "white"
        if level == "WARN": color = "yellow"
        if level == "ERR": color = "red"
        if level == "SUCCESS": color = "green"
        
        with self.lock:
            self.logs.append(f"[{t}] [{color}]{level:<7}[/] {msg}")
            if len(self.logs) > 18: self.logs.pop(0)

    def get_uptime(self):
        delta = datetime.now() - self.start_time
        return str(delta).split(".")[0]

state = AppState()

# --- MOTORE DI SCANSIONE DI RETE ---
class NetworkEngine:
    @staticmethod
    def scan_worker(target, ports):
        state.is_scanning = True
        state.open_ports = []
        total = len(ports)
        
        state.add_log(f"Inizio Audit Network su {target}", "INFO")
        
        for i, port in enumerate(ports):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.4)
                    result = s.connect_ex((target, port))
                    if result == 0:
                        try:
                            service = socket.getservbyport(port)
                        except:
                            service = "Unknown"
                        state.open_ports.append((port, service, "APERTA"))
                        state.add_log(f"Porta {port} ({service}) trovata!", "SUCCESS")
            except Exception as e:
                state.add_log(f"Errore porta {port}: {str(e)}", "ERR")
            
            state.scan_progress = int(((i + 1) / total) * 100)
            time.sleep(0.05)

        state.is_scanning = False
        state.add_log("Scansione completata correttamente", "SUCCESS")

# --- MOTORE WEB RECON ---
class WebEngine:
    @staticmethod
    def fetch_headers(target):
        state.add_log(f"Analisi Web Headers per {target}...", "INFO")
        url = f"http://{target}" if not target.startswith("http") else target
        try:
            r = requests.get(url, timeout=3)
            state.web_headers = dict(r.headers)
            state.add_log("Headers HTTP acquisiti", "SUCCESS")
        except Exception as e:
            state.add_log(f"Errore Web Recon: {str(e)}", "ERR")

# --- GENERATORE REPORT PDF ---
class ReportGenerator:
    @staticmethod
    def save():
        try:
            pdf = FPDF()
            pdf.add_page()
            pdf.set_font("Helvetica", 'B', 16)
            pdf.cell(0, 10, f"VORTEX SECURITY AUDIT - {state.target}", ln=True, align='C')
            pdf.set_font("Helvetica", size=10)
            pdf.ln(10)
            pdf.cell(0, 10, f"Data: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)
            pdf.cell(0, 10, f"OS Target: {platform.system()} {platform.release()}", ln=True)
            pdf.ln(5)
            pdf.set_font("Helvetica", 'B', 12)
            pdf.cell(0, 10, "Porte Aperte Rilevate:", ln=True)
            pdf.set_font("Helvetica", size=10)
            for p, s, st in state.open_ports:
                pdf.cell(0, 8, f"- Porta {p} ({s}): {st}", ln=True)
            
            filename = f"Audit_{int(time.time())}.pdf"
            pdf.output(filename)
            state.add_log(f"Report salvato: {filename}", "SUCCESS")
        except Exception as e:
            state.add_log(f"Errore salvataggio PDF: {str(e)}", "ERR")

# --- GESTORE INTERFACCIA (TUI) ---
class InterfaceManager:
    @staticmethod
    def make_layout() -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="upper", size=12),
            Layout(name="lower", size=18),
            Layout(name="footer", size=3)
        )
        layout["upper"].split_row(
            Layout(name="sys_info", ratio=1),
            Layout(name="scan_results", ratio=2)
        )
        layout["lower"].split_row(
            Layout(name="web_recon", ratio=1),
            Layout(name="logs", ratio=1)
        )
        return layout

    @staticmethod
    def get_sys_panel():
        table = Table.grid(expand=True)
        table.add_row(f"Uptime: [bold cyan]{state.get_uptime()}[/]")
        table.add_row(f"CPU Load: [red]{psutil.cpu_percent()}%[/]")
        table.add_row(f"RAM Usage: [yellow]{psutil.virtual_memory().percent}%[/]")
        table.add_row(f"Net Send: {psutil.net_io_counters().bytes_sent // 1024} KB")
        table.add_row(f"Net Recv: {psutil.net_io_counters().bytes_recv // 1024} KB")
        return Panel(table, title="[bold blue]System Analytics[/]", border_style="blue")

    @staticmethod
    def get_scan_panel():
        table = Table(title=f"Port Scan: {state.target}", expand=True, box=None)
        table.add_column("Porta", style="cyan")
        table.add_column("Servizio", style="white")
        table.add_column("Stato", style="green")
        
        for p, s, st in state.open_ports[-8:]: # Mostra ultime 8
            table.add_row(str(p), s, st)
        
        prog_msg = f"Progress: {state.scan_progress}%" if state.is_scanning else "Scanner IDLE"
        return Panel(table, title=f"[bold magenta]{prog_msg}[/]", border_style="magenta")

    @staticmethod
    def get_web_panel():
        headers_text = ""
        for k, v in list(state.web_headers.items())[:10]:
            headers_text += f"[dim]{k}:[/] {v[:30]}...\n"
        return Panel(Text.from_markup(headers_text or "Nessun dato web acquisito"), title="[bold yellow]Web Recon (Headers)[/]", border_style="yellow")

# --- MAIN LOOP ---
def main():
    console = Console()
    layout = InterfaceManager.make_layout()

    # Avvio Thread Operativi
    threading.Thread(target=NetworkEngine.scan_worker, args=(state.target, COMMON_PORTS), daemon=True).start()
    threading.Thread(target=WebEngine.fetch_headers, args=(state.target,), daemon=True).start()

    with Live(layout, refresh_per_second=4, screen=True):
        try:
            while True:
                # Header
                layout["header"].update(Panel(Align.center(f"[bold white]VORTEX-STRIKE[/] [magenta]v{VERSION}[/] - Advanced Audit Suite"), border_style="cyan"))
                
                # Update Pannelli
                layout["sys_info"].update(InterfaceManager.get_sys_panel())
                layout["scan_results"].update(InterfaceManager.get_scan_panel())
                layout["web_recon"].update(InterfaceManager.get_web_panel())
                
                # Log Panel
                log_content = Text.from_markup("\n".join(state.logs))
                layout["logs"].update(Panel(log_content, title="[bold green]Event Logs[/]", border_style="green"))

                # Footer
                footer_text = f"Target: {state.target} | Scansione: {'[blink red]ATTIVA[/]' if state.is_scanning else 'PRONTA'} | CTRL+C per Report & Exit"
                layout["footer"].update(Panel(Align.center(footer_text), border_style="cyan"))
                
                time.sleep(0.2)
        except KeyboardInterrupt:
            pass

    # Chiusura e Report
    console.clear()
    console.print("[bold yellow]Generazione Report Finale...[/]")
    ReportGenerator.save()
    console.print(Panel.fit("[bold green]Sessione terminata con successo.[/]\nControlla la cartella per il file PDF.", title="Vortex-Strike"))

if __name__ == "__main__":
    # Controllo Dipendenze
    try:
        import fpdf, rich, psutil, requests
    except ImportError:
        print("Errore: Installa le dipendenze con: pip install fpdf rich psutil requests")
        sys.exit(1)
        
    main()
