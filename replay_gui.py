import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
from replay_engine import ReplayEngine

class ReplayGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("CyberSec Replay Tool")
        self.root.geometry("650x550")

        self.engine = None
        
        # --- Config Section ---
        config_frame = ttk.LabelFrame(root, text="Configuration", padding="10")
        config_frame.pack(fill="x", padx=10, pady=5)

        # File Selection
        file_frame = ttk.Frame(config_frame)
        file_frame.pack(fill="x", pady=2)
        ttk.Label(file_frame, text="PCAP File:").pack(side="left")
        self.pcap_var = tk.StringVar()
        self.pcap_entry = ttk.Entry(file_frame, textvariable=self.pcap_var, width=50)
        self.pcap_entry.pack(side="left", padx=5)
        ttk.Button(file_frame, text="Browse", command=self.browse_file).pack(side="left")

        # Role Selection
        role_frame = ttk.Frame(config_frame)
        role_frame.pack(fill="x", pady=5)
        ttk.Label(role_frame, text="Role:").pack(side="left")
        self.role_var = tk.StringVar(value="client")
        ttk.Radiobutton(role_frame, text="Client (Initiator)", variable=self.role_var, value="client").pack(side="left", padx=10)
        ttk.Radiobutton(role_frame, text="Server (Listener)", variable=self.role_var, value="server").pack(side="left")

        # IP Config
        ip_frame = ttk.Frame(config_frame)
        ip_frame.pack(fill="x", pady=5)
        
        ttk.Label(ip_frame, text="Local IP:").grid(row=0, column=0, padx=5, sticky="e")
        self.local_ip_var = tk.StringVar()
        ttk.Entry(ip_frame, textvariable=self.local_ip_var, width=15).grid(row=0, column=1, padx=5)

        ttk.Label(ip_frame, text="Remote IP:").grid(row=0, column=2, padx=5, sticky="e")
        self.remote_ip_var = tk.StringVar()
        ttk.Entry(ip_frame, textvariable=self.remote_ip_var, width=15).grid(row=0, column=3, padx=5)

        ttk.Label(ip_frame, text="Timeout (s):").grid(row=0, column=4, padx=5, sticky="e")
        self.timeout_var = tk.StringVar(value="5")
        ttk.Entry(ip_frame, textvariable=self.timeout_var, width=5).grid(row=0, column=5, padx=5)

        # --- Controls ---
        ctrl_frame = ttk.Frame(root, padding="10")
        ctrl_frame.pack(fill="x")
        self.start_btn = ttk.Button(ctrl_frame, text="START REPLAY", command=self.start_thread)
        self.start_btn.pack(side="left", fill="x", expand=True, padx=5)
        
        self.stop_btn = ttk.Button(ctrl_frame, text="STOP", command=self.stop_replay, state="disabled")
        self.stop_btn.pack(side="left", fill="x", expand=True, padx=5)

        # --- Progress & Logs ---
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(root, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill="x", padx=10, pady=5)

        # Tabs for logs
        tab_control = ttk.Notebook(root)
        tab_log = ttk.Frame(tab_control)
        tab_control.add(tab_log, text="Live Packet Logs")
        tab_control.pack(expand=1, fill="both", padx=10, pady=5)

        self.log_area = scrolledtext.ScrolledText(tab_log, height=10, state='disabled')
        self.log_area.pack(expand=True, fill='both')

    def browse_file(self):
        filename = filedialog.askopenfilename(filetypes=[("PCAP Files", "*.pcap;*.pcapng"), ("All Files", "*.*")])
        if filename:
            self.pcap_var.set(filename)

    def log(self, message):
        """Thread-safe logging"""
        self.log_area.config(state='normal')
        self.log_area.insert(tk.END, message + "\n")
        self.log_area.see(tk.END)
        self.log_area.config(state='disabled')

    def update_progress(self, current, total):
        """Thread-safe progress bar update"""
        pct = (current / total) * 100
        self.progress_var.set(pct)

    def start_thread(self):
        # Validation
        if not self.pcap_var.get() or not self.local_ip_var.get() or not self.remote_ip_var.get():
            messagebox.showerror("Error", "Please fill in all fields (PCAP, Local IP, Remote IP)")
            return

        # UI State
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.log_area.config(state='normal')
        self.log_area.delete(1.0, tk.END)
        self.log_area.config(state='disabled')
        self.progress_var.set(0)

        # Config Dict
        try:
            t_out = int(self.timeout_var.get())
        except:
            t_out = 5

        config = {
            'pcap': self.pcap_var.get(),
            'mode': self.role_var.get(),
            'local_ip': self.local_ip_var.get(),
            'remote_ip': self.remote_ip_var.get(),
            'timeout': t_out
        }

        # Run in thread
        thread = threading.Thread(target=self.run_engine, args=(config,))
        thread.daemon = True
        thread.start()

    def run_engine(self, config):
        self.engine = ReplayEngine(config, log_callback=self.log, progress_callback=self.update_progress)
        try:
            self.engine.run()
        except Exception as e:
            self.log(f"CRITICAL ERROR: {e}")
        finally:
            self.reset_ui()

    def stop_replay(self):
        if self.engine:
            self.engine.stop()
            self.log("[!] Stopping...")

    def reset_ui(self):
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")

if __name__ == "__main__":
    root = tk.Tk()
    app = ReplayGUI(root)
    root.mainloop()