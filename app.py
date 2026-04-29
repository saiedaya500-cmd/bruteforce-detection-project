import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from datetime import datetime

from detector import analyze_logs, save_alerts


class PremiumBruteforcePlatform:
    def __init__(self, root):
        self.root = root
        self.root.title("Premium Brute Force Detection Platform")
        self.root.geometry("1500x880")
        self.root.minsize(1280, 760)

        self.log_file = None
        self.alerts = []
        self.filtered_alerts = []
        self.row_alert_map = {}
        self.selected_alert = None

        self.search_var = tk.StringVar()
        self.severity_var = tk.StringVar(value="Toutes")

        self.colors = {
            "bg": "#f3f6fb",
            "sidebar": "#071226",
            "sidebar2": "#0f1f3a",
            "card": "#ffffff",
            "border": "#dbe5f2",
            "title": "#0f172a",
            "text": "#1e293b",
            "muted": "#64748b",
            "blue": "#2563eb",
            "blue2": "#1d4ed8",
            "green": "#10b981",
            "green2": "#059669",
            "orange": "#f59e0b",
            "orange2": "#d97706",
            "red": "#ef4444",
            "red2": "#dc2626",
            "purple": "#7c3aed",
            "purple2": "#6d28d9",
            "critical_bg": "#fee2e2",
            "critical_fg": "#991b1b",
            "high_bg": "#fef3c7",
            "high_fg": "#92400e",
            "medium_bg": "#dbeafe",
            "medium_fg": "#1d4ed8",
            "low_bg": "#dcfce7",
            "low_fg": "#166534",
        }

        self.root.configure(bg=self.colors["bg"])

        self.setup_styles()
        self.create_layout()
        self.update_clock()

        self.search_var.trace_add("write", lambda *args: self.apply_filters())

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="white",
            foreground="#1e293b",
            rowheight=34,
            fieldbackground="white",
            font=("Segoe UI", 10)
        )

        style.configure(
            "Treeview.Heading",
            background="#1e3a8a",
            foreground="white",
            font=("Segoe UI", 10, "bold"),
            padding=8
        )

        style.map(
            "Treeview.Heading",
            background=[("active", "#2563eb")]
        )

        style.configure(
            "Premium.TNotebook",
            background=self.colors["bg"],
            borderwidth=0
        )

        style.configure(
            "Premium.TNotebook.Tab",
            font=("Segoe UI", 10, "bold"),
            padding=[18, 8],
            background="#e2e8f0",
            foreground="#334155"
        )

        style.map(
            "Premium.TNotebook.Tab",
            background=[("selected", "#2563eb")],
            foreground=[("selected", "white")]
        )

    def create_layout(self):
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_columnconfigure(1, weight=1)

        self.create_sidebar()
        self.create_main()

    def create_sidebar(self):
        sidebar = tk.Frame(self.root, bg=self.colors["sidebar"], width=285)
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.grid_propagate(False)

        logo = tk.Label(
            sidebar,
            text="🛡️",
            bg=self.colors["blue"],
            fg="white",
            font=("Segoe UI", 24, "bold"),
            width=3,
            height=1
        )
        logo.pack(pady=(28, 10))

        title = tk.Label(
            sidebar,
            text="Premium\nBrute Force\nDetection",
            bg=self.colors["sidebar"],
            fg="white",
            font=("Segoe UI", 19, "bold"),
            justify="center"
        )
        title.pack(pady=(0, 12))

        subtitle = tk.Label(
            sidebar,
            text="Cybersecurity Defensive Platform",
            bg=self.colors["sidebar"],
            fg="#94a3b8",
            font=("Segoe UI", 10),
            justify="center"
        )
        subtitle.pack(pady=(0, 24))

        self.sidebar_block(sidebar, "MODE", "Défensif uniquement", "🟢")
        self.sidebar_block(sidebar, "INPUT", "logs.csv", "📄")
        self.sidebar_block(sidebar, "OUTPUT", "alerts.csv", "📤")

        tk.Label(
            sidebar,
            text="WORKFLOW",
            bg=self.colors["sidebar"],
            fg="#94a3b8",
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", padx=22, pady=(20, 10))

        steps = [
            "1. Importer les logs",
            "2. Lire les événements",
            "3. Détecter les échecs",
            "4. Scoring du risque",
            "5. Afficher les alertes",
            "6. Exporter le rapport",
        ]

        for step in steps:
            item = tk.Label(
                sidebar,
                text=step,
                bg=self.colors["sidebar2"],
                fg="#e2e8f0",
                font=("Segoe UI", 10, "bold"),
                anchor="w",
                padx=14,
                pady=10
            )
            item.pack(fill="x", padx=18, pady=4)

        self.clock_label = tk.Label(
            sidebar,
            text="",
            bg=self.colors["sidebar"],
            fg="#cbd5e1",
            font=("Segoe UI", 10, "bold")
        )
        self.clock_label.pack(side="bottom", pady=(0, 14))

        footer = tk.Label(
            sidebar,
            text="Python • Tkinter • CSV\nSIEM Mini Dashboard",
            bg=self.colors["sidebar"],
            fg="#94a3b8",
            font=("Segoe UI", 9),
            justify="center"
        )
        footer.pack(side="bottom", pady=(0, 22))

    def sidebar_block(self, parent, label, value, icon):
        box = tk.Frame(parent, bg=self.colors["sidebar2"])
        box.pack(fill="x", padx=18, pady=6)

        tk.Label(
            box,
            text=icon,
            bg=self.colors["sidebar2"],
            fg="white",
            font=("Segoe UI", 16)
        ).pack(side="left", padx=(12, 8), pady=10)

        text_box = tk.Frame(box, bg=self.colors["sidebar2"])
        text_box.pack(side="left", fill="x", expand=True)

        tk.Label(
            text_box,
            text=label,
            bg=self.colors["sidebar2"],
            fg="#94a3b8",
            font=("Segoe UI", 8, "bold")
        ).pack(anchor="w")

        tk.Label(
            text_box,
            text=value,
            bg=self.colors["sidebar2"],
            fg="white",
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

    def create_main(self):
        main = tk.Frame(self.root, bg=self.colors["bg"])
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_rowconfigure(3, weight=1)
        main.grid_columnconfigure(0, weight=1)

        self.create_header(main)
        self.create_control_panel(main)
        self.create_kpi_section(main)

        self.notebook = ttk.Notebook(main, style="Premium.TNotebook")
        self.notebook.grid(row=3, column=0, sticky="nsew", padx=22, pady=(0, 12))

        self.dashboard_tab = tk.Frame(self.notebook, bg=self.colors["bg"])
        self.alerts_tab = tk.Frame(self.notebook, bg=self.colors["bg"])
        self.report_tab = tk.Frame(self.notebook, bg=self.colors["bg"])

        self.notebook.add(self.dashboard_tab, text="Dashboard")
        self.notebook.add(self.alerts_tab, text="Alertes")
        self.notebook.add(self.report_tab, text="Rapport")

        self.create_dashboard_tab()
        self.create_alerts_tab()
        self.create_report_tab()
        self.create_status_bar(main)

    def create_header(self, parent):
        header = tk.Frame(parent, bg=self.colors["bg"])
        header.grid(row=0, column=0, sticky="ew", padx=22, pady=(20, 12))
        header.grid_columnconfigure(0, weight=1)

        tk.Label(
            header,
            text="Détection intelligente d’une attaque par force brute",
            bg=self.colors["bg"],
            fg=self.colors["title"],
            font=("Segoe UI", 28, "bold")
        ).grid(row=0, column=0, sticky="w")

        tk.Label(
            header,
            text="Plateforme avancée pour analyser les logs, détecter les comportements suspects et générer un rapport.",
            bg=self.colors["bg"],
            fg=self.colors["muted"],
            font=("Segoe UI", 12)
        ).grid(row=1, column=0, sticky="w", pady=(5, 0))

        tk.Label(
            header,
            text="MODE DÉFENSIF",
            bg="#dcfce7",
            fg="#166534",
            font=("Segoe UI", 11, "bold"),
            padx=16,
            pady=8
        ).grid(row=0, column=1, rowspan=2, sticky="e")

    def create_control_panel(self, parent):
        card = self.card(parent)
        card.grid(row=1, column=0, sticky="ew", padx=22, pady=(0, 12))
        card.grid_columnconfigure(0, weight=1)

        tk.Label(
            card,
            text="Panneau de contrôle",
            bg="white",
            fg=self.colors["title"],
            font=("Segoe UI", 15, "bold")
        ).grid(row=0, column=0, sticky="w", padx=18, pady=(15, 10))

        buttons = tk.Frame(card, bg="white")
        buttons.grid(row=1, column=0, sticky="w", padx=18, pady=(0, 10))

        self.btn(buttons, "📂 Choisir logs.csv", self.choose_file, self.colors["blue"], self.colors["blue2"]).grid(row=0, column=0, padx=(0, 10))
        self.btn(buttons, "🔍 Analyser", self.analyze_file, self.colors["green"], self.colors["green2"]).grid(row=0, column=1, padx=10)

        self.save_button = self.btn(buttons, "📤 Export CSV", self.save_file, self.colors["orange"], self.colors["orange2"])
        self.save_button.grid(row=0, column=2, padx=10)
        self.save_button.config(state=tk.DISABLED)

        self.btn(buttons, "📋 Copier alerte", self.copy_selected_alert, self.colors["purple"], self.colors["purple2"]).grid(row=0, column=3, padx=10)
        self.btn(buttons, "🧹 Reset", self.reset_all, self.colors["red"], self.colors["red2"]).grid(row=0, column=4, padx=10)

        self.file_label = tk.Label(
            card,
            text="Aucun fichier sélectionné",
            bg="white",
            fg=self.colors["muted"],
            font=("Segoe UI", 10, "italic")
        )
        self.file_label.grid(row=2, column=0, sticky="w", padx=20, pady=(0, 14))

    def create_kpi_section(self, parent):
        frame = tk.Frame(parent, bg=self.colors["bg"])
        frame.grid(row=2, column=0, sticky="ew", padx=22, pady=(0, 12))

        for i in range(5):
            frame.grid_columnconfigure(i, weight=1)

        self.total_kpi = self.kpi(frame, 0, "Total alertes", "0", "#eaf2ff", "#175cd3")
        self.critical_kpi = self.kpi(frame, 1, "Critiques", "0", "#fee2e2", "#991b1b")
        self.high_kpi = self.kpi(frame, 2, "Élevées", "0", "#fef3c7", "#92400e")
        self.unique_ip_kpi = self.kpi(frame, 3, "IP suspectes", "0", "#f3e8ff", "#6b21a8")
        self.score_kpi = self.kpi(frame, 4, "Score max", "0", "#dcfce7", "#166534")

    def create_dashboard_tab(self):
        self.dashboard_tab.grid_rowconfigure(0, weight=1)
        self.dashboard_tab.grid_columnconfigure(0, weight=2)
        self.dashboard_tab.grid_columnconfigure(1, weight=1)

        chart_card = self.card(self.dashboard_tab)
        chart_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=10)
        chart_card.grid_rowconfigure(1, weight=1)
        chart_card.grid_columnconfigure(0, weight=1)

        tk.Label(
            chart_card,
            text="Répartition des alertes par gravité",
            bg="white",
            fg=self.colors["title"],
            font=("Segoe UI", 15, "bold")
        ).grid(row=0, column=0, sticky="w", padx=18, pady=(15, 8))

        self.chart_canvas = tk.Canvas(chart_card, bg="white", highlightthickness=0)
        self.chart_canvas.grid(row=1, column=0, sticky="nsew", padx=20, pady=20)

        summary_card = self.card(self.dashboard_tab)
        summary_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=10)
        summary_card.grid_columnconfigure(0, weight=1)

        tk.Label(
            summary_card,
            text="Résumé de sécurité",
            bg="white",
            fg=self.colors["title"],
            font=("Segoe UI", 15, "bold")
        ).grid(row=0, column=0, sticky="w", padx=18, pady=(15, 8))

        self.summary_text = tk.Text(
            summary_card,
            bg="#f8fafc",
            fg=self.colors["text"],
            font=("Segoe UI", 10),
            wrap="word",
            relief="solid",
            bd=1
        )
        self.summary_text.grid(row=1, column=0, sticky="nsew", padx=18, pady=(0, 18))
        summary_card.grid_rowconfigure(1, weight=1)
        self.set_text(self.summary_text, "Aucune analyse lancée.\n\nChoisissez logs.csv puis cliquez sur Analyser.")

    def create_alerts_tab(self):
        self.alerts_tab.grid_rowconfigure(1, weight=1)
        self.alerts_tab.grid_columnconfigure(0, weight=3)
        self.alerts_tab.grid_columnconfigure(1, weight=2)

        filter_card = self.card(self.alerts_tab)
        filter_card.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(10, 10))
        filter_card.grid_columnconfigure(3, weight=1)

        tk.Label(filter_card, text="Filtrer par gravité", bg="white", fg=self.colors["title"], font=("Segoe UI", 10, "bold")).grid(row=0, column=0, padx=(18, 8), pady=12)
        combo = ttk.Combobox(
            filter_card,
            textvariable=self.severity_var,
            values=["Toutes", "CRITIQUE", "ÉLEVÉ", "MOYEN", "FAIBLE"],
            state="readonly",
            width=15
        )
        combo.grid(row=0, column=1, padx=8, pady=12)
        combo.bind("<<ComboboxSelected>>", lambda e: self.apply_filters())

        tk.Label(filter_card, text="Recherche", bg="white", fg=self.colors["title"], font=("Segoe UI", 10, "bold")).grid(row=0, column=2, padx=(20, 8), pady=12)

        tk.Entry(
            filter_card,
            textvariable=self.search_var,
            font=("Segoe UI", 10),
            relief="solid",
            bd=1,
            width=36
        ).grid(row=0, column=3, padx=8, pady=12, sticky="e")

        self.btn(filter_card, "Effacer filtre", self.clear_filters, "#64748b", "#475569").grid(row=0, column=4, padx=18, pady=10)

        table_card = self.card(self.alerts_tab)
        table_card.grid(row=1, column=0, sticky="nsew", padx=(0, 10), pady=(0, 10))
        table_card.grid_rowconfigure(1, weight=1)
        table_card.grid_columnconfigure(0, weight=1)

        tk.Label(
            table_card,
            text="Alertes détectées",
            bg="white",
            fg=self.colors["title"],
            font=("Segoe UI", 15, "bold")
        ).grid(row=0, column=0, sticky="w", padx=18, pady=(15, 8))

        table_frame = tk.Frame(table_card, bg="white")
        table_frame.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 14))
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        columns = ("time", "user", "ip", "type", "severity", "score", "context")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")

        headings = {
            "time": "Date",
            "user": "Utilisateur",
            "ip": "Adresse IP",
            "type": "Type d’alerte",
            "severity": "Gravité",
            "score": "Score",
            "context": "Contexte"
        }

        widths = {
            "time": 150,
            "user": 110,
            "ip": 135,
            "type": 250,
            "severity": 100,
            "score": 80,
            "context": 260
        }

        for col in columns:
            self.tree.heading(col, text=headings[col])
            anchor = "center" if col in ["time", "user", "ip", "severity", "score"] else "w"
            self.tree.column(col, width=widths[col], anchor=anchor)

        self.tree.tag_configure("CRITIQUE", background=self.colors["critical_bg"], foreground=self.colors["critical_fg"])
        self.tree.tag_configure("ÉLEVÉ", background=self.colors["high_bg"], foreground=self.colors["high_fg"])
        self.tree.tag_configure("MOYEN", background=self.colors["medium_bg"], foreground=self.colors["medium_fg"])
        self.tree.tag_configure("FAIBLE", background=self.colors["low_bg"], foreground=self.colors["low_fg"])

        y_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)

        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")

        self.tree.bind("<<TreeviewSelect>>", self.on_row_select)

        detail_card = self.card(self.alerts_tab)
        detail_card.grid(row=1, column=1, sticky="nsew", padx=(10, 0), pady=(0, 10))
        detail_card.grid_columnconfigure(0, weight=1)

        tk.Label(
            detail_card,
            text="Détails de l’alerte",
            bg="white",
            fg=self.colors["title"],
            font=("Segoe UI", 15, "bold")
        ).grid(row=0, column=0, sticky="w", padx=18, pady=(15, 10))

        self.detail_title = tk.Label(
            detail_card,
            text="Aucune alerte sélectionnée",
            bg="#f8fafc",
            fg=self.colors["muted"],
            font=("Segoe UI", 12, "bold"),
            wraplength=380,
            justify="left",
            padx=14,
            pady=14
        )
        self.detail_title.grid(row=1, column=0, sticky="ew", padx=18, pady=(0, 12))

        self.detail_fields = {}
        row = 2
        for key, label in [("time", "Date"), ("user", "Utilisateur"), ("ip", "Adresse IP"), ("severity", "Gravité"), ("score", "Score")]:
            self.detail_row(detail_card, row, label, key)
            row += 1

        tk.Label(detail_card, text="Description", bg="white", fg=self.colors["title"], font=("Segoe UI", 10, "bold")).grid(row=row, column=0, sticky="w", padx=18, pady=(12, 4))
        row += 1

        self.description_text = tk.Text(detail_card, height=5, bg="#f8fafc", fg=self.colors["text"], font=("Segoe UI", 10), relief="solid", bd=1, wrap="word")
        self.description_text.grid(row=row, column=0, sticky="ew", padx=18, pady=(0, 10))
        self.description_text.config(state=tk.DISABLED)
        row += 1

        tk.Label(detail_card, text="Contexte", bg="white", fg=self.colors["title"], font=("Segoe UI", 10, "bold")).grid(row=row, column=0, sticky="w", padx=18, pady=(8, 4))
        row += 1

        self.context_text = tk.Text(detail_card, height=4, bg="#f8fafc", fg=self.colors["text"], font=("Segoe UI", 10), relief="solid", bd=1, wrap="word")
        self.context_text.grid(row=row, column=0, sticky="ew", padx=18, pady=(0, 12))
        self.context_text.config(state=tk.DISABLED)

    def create_report_tab(self):
        self.report_tab.grid_rowconfigure(0, weight=1)
        self.report_tab.grid_columnconfigure(0, weight=1)

        card = self.card(self.report_tab)
        card.grid(row=0, column=0, sticky="nsew", pady=10)
        card.grid_rowconfigure(1, weight=1)
        card.grid_columnconfigure(0, weight=1)

        top = tk.Frame(card, bg="white")
        top.grid(row=0, column=0, sticky="ew", padx=18, pady=(15, 10))
        top.grid_columnconfigure(0, weight=1)

        tk.Label(
            top,
            text="Rapport automatique",
            bg="white",
            fg=self.colors["title"],
            font=("Segoe UI", 15, "bold")
        ).grid(row=0, column=0, sticky="w")

        self.btn(top, "Générer rapport", self.generate_report, self.colors["blue"], self.colors["blue2"]).grid(row=0, column=1, padx=6)
        self.btn(top, "Copier rapport", self.copy_report, self.colors["purple"], self.colors["purple2"]).grid(row=0, column=2, padx=6)

        self.report_text = tk.Text(
            card,
            bg="#f8fafc",
            fg=self.colors["text"],
            font=("Consolas", 10),
            relief="solid",
            bd=1,
            wrap="word"
        )
        self.report_text.grid(row=1, column=0, sticky="nsew", padx=18, pady=(0, 18))
        self.set_text(self.report_text, "Cliquez sur « Générer rapport » après l’analyse.")

    def create_status_bar(self, parent):
        self.status = tk.Label(
            parent,
            text="Prêt. Sélectionnez logs.csv pour commencer.",
            bg="#071226",
            fg="#cbd5e1",
            font=("Segoe UI", 9),
            anchor="w",
            padx=14,
            pady=8
        )
        self.status.grid(row=4, column=0, sticky="ew")

    def card(self, parent):
        return tk.Frame(
            parent,
            bg="white",
            highlightbackground=self.colors["border"],
            highlightthickness=1
        )

    def btn(self, parent, text, command, bg, active_bg):
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg="white",
            activebackground=active_bg,
            activeforeground="white",
            font=("Segoe UI", 10, "bold"),
            bd=0,
            padx=18,
            pady=11,
            cursor="hand2"
        )

    def kpi(self, parent, col, title, value, bg, fg):
        card = self.card(parent)
        card.grid(row=0, column=col, sticky="ew", padx=6)

        tk.Label(card, text=title, bg="white", fg=self.colors["muted"], font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=16, pady=(14, 5))

        value_label = tk.Label(card, text=value, bg=bg, fg=fg, font=("Segoe UI", 24, "bold"), padx=16, pady=6)
        value_label.pack(anchor="w", padx=16, pady=(0, 14))

        return value_label

    def detail_row(self, parent, row, label, key):
        frame = tk.Frame(parent, bg="white")
        frame.grid(row=row, column=0, sticky="ew", padx=18, pady=5)
        frame.grid_columnconfigure(1, weight=1)

        tk.Label(frame, text=label, bg="white", fg=self.colors["muted"], font=("Segoe UI", 9, "bold"), width=13, anchor="w").grid(row=0, column=0, sticky="w")

        value = tk.Label(frame, text="-", bg="white", fg=self.colors["text"], font=("Segoe UI", 10), anchor="w", wraplength=300, justify="left")
        value.grid(row=0, column=1, sticky="w")

        self.detail_fields[key] = value

    def choose_file(self):
        file_path = filedialog.askopenfilename(
            title="Choisir le fichier logs.csv",
            filetypes=[("CSV files", "*.csv")]
        )

        if file_path:
            self.log_file = file_path
            self.file_label.config(text=f"Fichier sélectionné : {os.path.basename(file_path)}", fg=self.colors["green"])
            self.status.config(text=f"Fichier chargé : {file_path}")

    def analyze_file(self):
        if not self.log_file:
            messagebox.showwarning("Fichier manquant", "Choisissez d’abord logs.csv.")
            return

        try:
            self.status.config(text="Analyse en cours...")
            self.root.update_idletasks()

            self.alerts = analyze_logs(self.log_file)
            self.apply_filters()
            self.update_kpis()
            self.update_chart()
            self.update_summary()
            self.clear_details()
            self.generate_report()

            count = len(self.alerts)
            self.save_button.config(state=tk.NORMAL if count > 0 else tk.DISABLED)
            self.status.config(text=f"Analyse terminée : {count} alerte(s) détectée(s).")

            if count == 0:
                messagebox.showinfo("Résultat", "Aucune activité suspecte détectée.")

        except Exception as error:
            messagebox.showerror("Erreur", f"Erreur pendant l’analyse :\n{error}")
            self.status.config(text="Erreur pendant l’analyse.")

    def apply_filters(self):
        severity = self.severity_var.get()
        query = self.search_var.get().strip().lower()

        filtered = []

        for alert in self.alerts:
            if severity != "Toutes" and alert.get("severity") != severity:
                continue

            search_text = " ".join([
                str(alert.get("time", "")),
                str(alert.get("user", "")),
                str(alert.get("ip", "")),
                str(alert.get("type", "")),
                str(alert.get("severity", "")),
                str(alert.get("score", "")),
                str(alert.get("description", "")),
                str(alert.get("context", ""))
            ]).lower()

            if query and query not in search_text:
                continue

            filtered.append(alert)

        self.filtered_alerts = filtered
        self.populate_table(filtered)

    def populate_table(self, alerts):
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.row_alert_map = {}

        for index, alert in enumerate(alerts):
            iid = str(index)
            severity = alert.get("severity", "FAIBLE")

            self.tree.insert(
                "",
                tk.END,
                iid=iid,
                values=(
                    alert.get("time", ""),
                    alert.get("user", ""),
                    alert.get("ip", ""),
                    alert.get("type", ""),
                    alert.get("severity", ""),
                    alert.get("score", ""),
                    alert.get("context", "")
                ),
                tags=(severity,)
            )

            self.row_alert_map[iid] = alert

    def update_kpis(self):
        total = len(self.alerts)
        critical = sum(1 for a in self.alerts if a.get("severity") == "CRITIQUE")
        high = sum(1 for a in self.alerts if a.get("severity") == "ÉLEVÉ")
        unique_ips = len(set(a.get("ip") for a in self.alerts))
        max_score = max([int(a.get("score", 0)) for a in self.alerts], default=0)

        self.total_kpi.config(text=str(total))
        self.critical_kpi.config(text=str(critical))
        self.high_kpi.config(text=str(high))
        self.unique_ip_kpi.config(text=str(unique_ips))
        self.score_kpi.config(text=str(max_score))

    def update_chart(self):
        self.chart_canvas.delete("all")

        counts = {
            "CRITIQUE": sum(1 for a in self.alerts if a.get("severity") == "CRITIQUE"),
            "ÉLEVÉ": sum(1 for a in self.alerts if a.get("severity") == "ÉLEVÉ"),
            "MOYEN": sum(1 for a in self.alerts if a.get("severity") == "MOYEN"),
            "FAIBLE": sum(1 for a in self.alerts if a.get("severity") == "FAIBLE"),
        }

        colors = {
            "CRITIQUE": self.colors["critical_fg"],
            "ÉLEVÉ": self.colors["high_fg"],
            "MOYEN": self.colors["medium_fg"],
            "FAIBLE": self.colors["low_fg"],
        }

        width = max(self.chart_canvas.winfo_width(), 600)
        height = max(self.chart_canvas.winfo_height(), 300)

        margin_left = 90
        margin_bottom = 60
        bar_width = 85
        gap = 55
        max_value = max(counts.values(), default=1)
        if max_value == 0:
            max_value = 1

        self.chart_canvas.create_text(
            width // 2,
            25,
            text="Nombre d’alertes par niveau de gravité",
            fill=self.colors["title"],
            font=("Segoe UI", 14, "bold")
        )

        x = margin_left

        for severity, count in counts.items():
            bar_height = int((height - 120) * count / max_value)
            y1 = height - margin_bottom - bar_height
            y2 = height - margin_bottom

            self.chart_canvas.create_rectangle(
                x,
                y1,
                x + bar_width,
                y2,
                fill=colors[severity],
                outline=""
            )

            self.chart_canvas.create_text(
                x + bar_width // 2,
                y1 - 15,
                text=str(count),
                fill=self.colors["title"],
                font=("Segoe UI", 12, "bold")
            )

            self.chart_canvas.create_text(
                x + bar_width // 2,
                height - 35,
                text=severity,
                fill=self.colors["muted"],
                font=("Segoe UI", 10, "bold")
            )

            x += bar_width + gap

    def update_summary(self):
        total = len(self.alerts)
        critical = sum(1 for a in self.alerts if a.get("severity") == "CRITIQUE")
        high = sum(1 for a in self.alerts if a.get("severity") == "ÉLEVÉ")
        ips = sorted(set(a.get("ip") for a in self.alerts))
        users = sorted(set(a.get("user") for a in self.alerts))
        max_score = max([int(a.get("score", 0)) for a in self.alerts], default=0)

        text = (
            "Résumé après analyse\n"
            "=====================\n\n"
            f"Total des alertes : {total}\n"
            f"Alertes critiques : {critical}\n"
            f"Alertes élevées   : {high}\n"
            f"Score maximal     : {max_score}\n\n"
            f"IP suspectes      : {', '.join(ips) if ips else '-'}\n"
            f"Comptes ciblés    : {', '.join(users) if users else '-'}\n\n"
            "Interprétation :\n"
        )

        if total == 0:
            text += "- Aucune activité suspecte détectée.\n"
        else:
            text += "- Des comportements suspects ont été détectés dans les logs.\n"
            text += "- Les comptes sensibles comme admin ou root doivent être surveillés.\n"
            text += "- Les connexions réussies après plusieurs échecs sont considérées comme critiques.\n"

        self.set_text(self.summary_text, text)

    def on_row_select(self, event):
        selected = self.tree.selection()
        if not selected:
            return

        alert = self.row_alert_map.get(selected[0])
        if alert:
            self.selected_alert = alert
            self.show_details(alert)

    def show_details(self, alert):
        severity = alert.get("severity")

        self.detail_title.config(
            text=alert.get("type", "Alerte"),
            bg=self.get_severity_bg(severity),
            fg=self.get_severity_fg(severity)
        )

        for key, label in self.detail_fields.items():
            label.config(text=str(alert.get(key, "-")))

        self.set_text(self.description_text, alert.get("description", "-"))
        self.set_text(self.context_text, alert.get("context", "-"))

    def clear_details(self):
        self.selected_alert = None

        self.detail_title.config(
            text="Aucune alerte sélectionnée",
            bg="#f8fafc",
            fg=self.colors["muted"]
        )

        for label in self.detail_fields.values():
            label.config(text="-")

        self.set_text(self.description_text, "")
        self.set_text(self.context_text, "")

    def generate_report(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        total = len(self.alerts)
        critical = sum(1 for a in self.alerts if a.get("severity") == "CRITIQUE")
        high = sum(1 for a in self.alerts if a.get("severity") == "ÉLEVÉ")
        max_score = max([int(a.get("score", 0)) for a in self.alerts], default=0)

        report = (
            "RAPPORT DE DÉTECTION - BRUTE FORCE\n"
            "===================================\n\n"
            f"Date de génération : {now}\n"
            f"Fichier analysé    : {os.path.basename(self.log_file) if self.log_file else '-'}\n\n"
            "STATISTIQUES\n"
            "------------\n"
            f"Total alertes      : {total}\n"
            f"Alertes critiques  : {critical}\n"
            f"Alertes élevées    : {high}\n"
            f"Score maximal      : {max_score}\n\n"
            "ALERTES DÉTECTÉES\n"
            "-----------------\n"
        )

        if not self.alerts:
            report += "Aucune alerte détectée.\n"
        else:
            for i, alert in enumerate(self.alerts, start=1):
                report += (
                    f"\nAlerte {i}\n"
                    f"Date        : {alert.get('time', '')}\n"
                    f"Utilisateur : {alert.get('user', '')}\n"
                    f"IP          : {alert.get('ip', '')}\n"
                    f"Type        : {alert.get('type', '')}\n"
                    f"Gravité     : {alert.get('severity', '')}\n"
                    f"Score       : {alert.get('score', '')}\n"
                    f"Description : {alert.get('description', '')}\n"
                    f"Contexte    : {alert.get('context', '')}\n"
                )

        report += (
            "\nCONCLUSION\n"
            "----------\n"
            "Cette plateforme est défensive. Elle ne réalise aucune attaque réelle.\n"
            "Elle analyse les journaux de connexion afin d’identifier des comportements suspects.\n"
        )

        self.set_text(self.report_text, report)

    def copy_report(self):
        content = self.report_text.get("1.0", tk.END).strip()
        self.root.clipboard_clear()
        self.root.clipboard_append(content)
        messagebox.showinfo("Copié", "Le rapport a été copié.")

    def copy_selected_alert(self):
        if not self.selected_alert:
            messagebox.showinfo("Information", "Sélectionnez une alerte dans le tableau.")
            return

        alert = self.selected_alert

        text = (
            f"Date: {alert.get('time', '')}\n"
            f"Utilisateur: {alert.get('user', '')}\n"
            f"IP: {alert.get('ip', '')}\n"
            f"Type: {alert.get('type', '')}\n"
            f"Gravité: {alert.get('severity', '')}\n"
            f"Score: {alert.get('score', '')}\n"
            f"Description: {alert.get('description', '')}\n"
            f"Contexte: {alert.get('context', '')}"
        )

        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        messagebox.showinfo("Copié", "L’alerte sélectionnée a été copiée.")

    def save_file(self):
        if not self.alerts:
            messagebox.showinfo("Information", "Aucune alerte à sauvegarder.")
            return

        output_file = filedialog.asksaveasfilename(
            title="Sauvegarder les alertes",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="alerts.csv"
        )

        if output_file:
            save_alerts(self.alerts, output_file)
            messagebox.showinfo("Succès", f"Les alertes ont été sauvegardées dans :\n{output_file}")
            self.status.config(text=f"Export terminé : {output_file}")

    def clear_filters(self):
        self.severity_var.set("Toutes")
        self.search_var.set("")
        self.apply_filters()

    def reset_all(self):
        self.log_file = None
        self.alerts = []
        self.filtered_alerts = []
        self.row_alert_map = {}
        self.selected_alert = None

        self.file_label.config(text="Aucun fichier sélectionné", fg=self.colors["muted"])
        self.save_button.config(state=tk.DISABLED)

        self.total_kpi.config(text="0")
        self.critical_kpi.config(text="0")
        self.high_kpi.config(text="0")
        self.unique_ip_kpi.config(text="0")
        self.score_kpi.config(text="0")

        self.clear_filters()
        self.clear_details()
        self.update_chart()
        self.set_text(self.summary_text, "Aucune analyse lancée.\n\nChoisissez logs.csv puis cliquez sur Analyser.")
        self.set_text(self.report_text, "Cliquez sur « Générer rapport » après l’analyse.")

        self.status.config(text="Réinitialisation terminée.")

    def get_severity_bg(self, severity):
        if severity == "CRITIQUE":
            return self.colors["critical_bg"]
        if severity == "ÉLEVÉ":
            return self.colors["high_bg"]
        if severity == "MOYEN":
            return self.colors["medium_bg"]
        return self.colors["low_bg"]

    def get_severity_fg(self, severity):
        if severity == "CRITIQUE":
            return self.colors["critical_fg"]
        if severity == "ÉLEVÉ":
            return self.colors["high_fg"]
        if severity == "MOYEN":
            return self.colors["medium_fg"]
        return self.colors["low_fg"]

    def set_text(self, widget, text):
        widget.config(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, text)
        widget.config(state=tk.DISABLED)

    def update_clock(self):
        now = datetime.now().strftime("%d/%m/%Y  %H:%M:%S")
        self.clock_label.config(text=now)
        self.root.after(1000, self.update_clock)


if __name__ == "__main__":
    root = tk.Tk()
    app = PremiumBruteforcePlatform(root)
    root.mainloop()