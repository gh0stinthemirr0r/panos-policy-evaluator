#!/usr/bin/env python3
"""PAN-OS Policy Evaluator 2.0 desktop application.

Read-only, scope-aware analysis with evidence, asynchronous operation and audit exports.
See README.md for setup, operating instructions and analysis limitations.
Original evaluator author: Aaron Stovall.
"""
from __future__ import annotations
import os
import sys
import json
import datetime as dt
import hashlib
import queue
import threading
import tempfile
from dataclasses import asdict
from policy_core import AnalysisCancelled, spreadsheet_safe
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple, Optional

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# Diagnostic function to check dependencies
def check_dependencies():
    """Check if all required dependencies are available"""
    issues = []

    issues.append("HTTPS XML API: available (Python standard library)")

    # Check pandas
    try:
        import pandas as pd
        issues.append("pandas: ✅ AVAILABLE")
    except ImportError:
        issues.append("pandas: NOT AVAILABLE - Run: pip install pandas")

    # Check tabulate
    try:
        import tabulate
        issues.append("tabulate: ✅ AVAILABLE")
    except ImportError:
        issues.append("tabulate: NOT AVAILABLE - Run: pip install tabulate")

    # Check reportlab
    try:
        import reportlab
        issues.append("reportlab: ✅ AVAILABLE")
    except ImportError:
        issues.append("reportlab: NOT AVAILABLE - Run: pip install reportlab")

    # Check openpyxl
    try:
        import openpyxl
        issues.append("openpyxl: ✅ AVAILABLE")
    except ImportError:
        issues.append("openpyxl: NOT AVAILABLE - Run: pip install openpyxl")

    return issues

import pandas as pd
from tabulate import tabulate

# Optional for XLSX styling and PDF
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, landscape
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

APP_NAME = "PAN-OS Policy Evaluator"
CONF_FILE = "evaluator.conf"

# -----------------------------
# Utility helpers
# -----------------------------

def now_iso() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def read_conf(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_conf(path: str, data: Dict[str, Any]) -> None:
    data = {k: v for k, v in data.items() if k != "api_key"}
    folder = os.path.dirname(os.path.abspath(path))
    fd, temporary = tempfile.mkstemp(prefix=".evaluator-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)


def as_set(x: Optional[List[str]]) -> set:
    return set(x or [])


def any_intersection(a: set, b: set) -> bool:
    if not a or not b:
        return False
    return not a.isdisjoint(b)


def normalize_list(x: Any) -> List[str]:
    if x is None:
        return []
    if isinstance(x, str):
        return [x]
    try:
        return list(x)
    except Exception:
        return [str(x)]


from policy_core import RuleLike, Proposal, ShadowFinding, Analyzer, CSVReader, analyze, export_bundle
from panos_reader import PanOSReader


# -----------------------------
# Exporters (CSV / XLSX / HTML / PDF)
# -----------------------------
class Exporter:
    HEADER_ORDER = [
        "Position","Name","Tags","Type","Source Zone","Source Address","Source User","Source Device",
        "Destination Zone","Destination Address","Destination Device","Application","Service","Action",
        "Profile","Options","Rule Usage Hit Count","Rule Usage Last Hit","Rule Usage First Hit",
        "Rule Usage Apps Seen","Days With No New Apps","Modified","Created","Recommendation"
    ]

    @staticmethod
    def _sanitize_df_for_export(df: pd.DataFrame) -> pd.DataFrame:
        """Return a copy of df with all values converted to simple scalars/strings.
        Prevents errors like 'truth value of an array is ambiguous' during export.
        """
        def to_scalar_string(value: Any) -> Any:
            # Fast path for common scalars and None
            if value is None:
                return ""
            if isinstance(value, (str, int, float, bool)):
                return spreadsheet_safe(value)
            # Avoid using pd.isna on non-scalars; it can return an array
            try:
                # Handle pandas NA/NaN scalars
                if isinstance(value, float) and pd.isna(value):
                    return ""
            except Exception:
                pass

            # Join common iterable types
            if isinstance(value, (list, tuple, set)):
                return spreadsheet_safe(", ".join([str(x) for x in value]))

            # Handle objects that can be converted to list (e.g., numpy arrays)
            tolist = getattr(value, "tolist", None)
            if callable(tolist):
                try:
                    seq = tolist()
                    return ", ".join([str(x) for x in seq])
                except Exception:
                    pass

            # Fallback to string
            return str(value)

        clean = df.copy()
        for col in clean.columns:
            clean[col] = clean[col].map(to_scalar_string).map(spreadsheet_safe)
        return clean

    @staticmethod
    def dataframe_with_recommendations(df_rules: pd.DataFrame,
                                       unused: List[RuleLike],
                                       shadows: List[ShadowFinding],
                                       merges: List[Proposal]) -> pd.DataFrame:
        df = df_rules.copy()
        df["Recommendation"] = ""

        # Map: rule -> rec lines
        recs: Dict[str, List[str]] = {}

        # Unused (0 hits) => recommend disable
        for r in unused:
            recs.setdefault(r.name, []).append("Review zero hits: validate counter resets, observation period and business use before changes.")

        # Shadows => call out shadowing rule and suggest consolidation
        for s in shadows:
            recs.setdefault(s.shadowed_rule, []).append(
                f"Shadowed by '{s.shadowing_rule}' (pos {s.shadowing_position}); consider merge into top-most and remove after review."
            )

        # Merges => suggest merge group with positions
        for p in merges:
            for rn in p.source_rules:
                # Get position numbers for all rules in the merge group
                merge_positions = [f"{name} (pos {pos})" for name, pos in zip(p.source_rules, p.positions)]
                other_rules_with_pos = [f"{name} (pos {pos})" for name, pos in zip(p.source_rules, p.positions) if name != rn]
                msg = (
                    f"Merge-candidate with {', '.join(other_rules_with_pos)}"
                    f"; confidence={p.confidence}. {p.order_reason or ''}"
                ).strip()
                recs.setdefault(rn, []).append(msg)

        # Apply back to df
        df["Recommendation"] = df["Name"].map(lambda n: " | ".join(recs.get(n, [])))

        # Reorder columns and fill NaNs
        for col in Exporter.HEADER_ORDER:
            if col not in df.columns:
                df[col] = ""
        df = df[Exporter.HEADER_ORDER]
        df.fillna("", inplace=True)
        df.sort_values(by=["Position"], inplace=True)
        df.reset_index(drop=True, inplace=True)
        return df

    @staticmethod
    def export_csv(df: pd.DataFrame, path: str) -> str:
        clean = Exporter._sanitize_df_for_export(df)
        clean.to_csv(path, index=False)
        return path

    @staticmethod
    def export_xlsx(df: pd.DataFrame, path: str) -> str:
        # Column coloring & header style
        wb = pd.ExcelWriter(path, engine="openpyxl")
        clean = Exporter._sanitize_df_for_export(df)
        clean.to_excel(wb, sheet_name="Policy", index=False)
        wb.book.active = 0
        ws = wb.book["Policy"]
        # Style header
        from openpyxl.styles import PatternFill, Font, Alignment, Border, Side
        header_fill = PatternFill("solid", fgColor="DDDDDD")
        header_font = Font(bold=True)
        center = Alignment(horizontal="center", vertical="center")
        thin = Side(border_style="thin", color="CCCCCC")
        border = Border(left=thin, right=thin, top=thin, bottom=thin)

        for cell in ws[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = center
            cell.border = border

        # Zebra column colors to improve readability
        col_fills = ["FFFFFF", "F2F8FF"]  # alternate
        for idx, col_cells in enumerate(ws.iter_cols(min_row=2, max_row=ws.max_row, min_col=1, max_col=ws.max_column), start=1):
            fill = PatternFill("solid", fgColor=col_fills[(idx - 1) % 2])
            for cell in col_cells:
                cell.fill = fill
                cell.border = border

        # Set reasonable column widths
        for col in ws.columns:
            max_len = 12
            col_letter = col[0].column_letter
            for cell in col:
                try:
                    max_len = max(max_len, len(str(cell.value)))
                except Exception:
                    pass
            ws.column_dimensions[col_letter].width = min(max_len + 4, 60)

        wb.close()
        return path

    @staticmethod
    def export_csv_with_tabs(df_analysis: pd.DataFrame, df_overview: pd.DataFrame, path: str) -> str:
        """Export both analysis and overview data to a single CSV file with sections"""
        with open(path, 'w', newline='', encoding='utf-8') as f:
            # Write overview section
            f.write("=== OVERVIEW ===\n")
            clean_overview = Exporter._sanitize_df_for_export(df_overview)
            clean_overview.to_csv(f, index=False)

            # Add separator
            f.write("\n\n=== ANALYSIS ===\n")

            # Write analysis section
            clean_analysis = Exporter._sanitize_df_for_export(df_analysis)
            clean_analysis.to_csv(f, index=False)

        return path

    @staticmethod
    def export_xlsx_with_tabs(df_analysis: pd.DataFrame, df_overview: pd.DataFrame, path: str) -> str:
        """Export both analysis and overview data to Excel with separate sheets"""
        wb = pd.ExcelWriter(path, engine="openpyxl")

        # Export overview sheet
        clean_overview = Exporter._sanitize_df_for_export(df_overview)
        clean_overview.to_excel(wb, sheet_name="Overview", index=False)

        # Export analysis sheet
        clean_analysis = Exporter._sanitize_df_for_export(df_analysis)
        clean_analysis.to_excel(wb, sheet_name="Analysis", index=False)

        # Style both sheets
        from openpyxl.styles import PatternFill, Font, Alignment, Border, Side
        header_fill = PatternFill("solid", fgColor="DDDDDD")
        header_font = Font(bold=True)
        center = Alignment(horizontal="center", vertical="center")
        thin = Side(border_style="thin", color="CCCCCC")
        border = Border(left=thin, right=thin, top=thin, bottom=thin)

        # Style overview sheet
        ws_overview = wb.book["Overview"]
        for cell in ws_overview[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = center
            cell.border = border

        # Style analysis sheet
        ws_analysis = wb.book["Analysis"]
        for cell in ws_analysis[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = center
            cell.border = border

        # Zebra column colors for both sheets
        col_fills = ["FFFFFF", "F2F8FF"]
        for ws in [ws_overview, ws_analysis]:
            for idx, col_cells in enumerate(ws.iter_cols(min_row=2, max_row=ws.max_row, min_col=1, max_col=ws.max_column), start=1):
                fill = PatternFill("solid", fgColor=col_fills[(idx - 1) % 2])
                for cell in col_cells:
                    cell.fill = fill
                    cell.border = border

        # Set column widths for both sheets
        for ws in [ws_overview, ws_analysis]:
            for col in ws.columns:
                max_len = 12
                col_letter = col[0].column_letter
                for cell in col:
                    try:
                        max_len = max(max_len, len(str(cell.value)))
                    except Exception:
                        pass
                ws.column_dimensions[col_letter].width = min(max_len + 4, 60)

        wb.close()
        return path

    @staticmethod
    def export_html(df: pd.DataFrame, path: str) -> str:
        html = df.to_html(index=False, escape=True, border=0)
        template = f"""
        <html>
        <head>
          <meta charset='utf-8'>
          <title>{APP_NAME} Report</title>
          <style>
            body {{
              font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
              margin: 0;
              padding: 20px;
              background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
              color: #e2e8f0;
              min-height: 100vh;
            }}
            .container {{
              max-width: 1400px;
              margin: 0 auto;
              background: rgba(30, 41, 59, 0.8);
              border-radius: 12px;
              padding: 30px;
              box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.1), 0 10px 10px -5px rgba(0, 0, 0, 0.04);
            }}
            h1 {{
              color: #3b82f6;
              font-size: 2.5em;
              margin-bottom: 10px;
              text-align: center;
              text-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
            }}
            .subtitle {{
              text-align: center;
              color: #94a3b8;
              margin-bottom: 30px;
              font-size: 1.1em;
            }}
            table {{
              border-collapse: collapse;
              width: 100%;
              background: #1e293b;
              border-radius: 8px;
              overflow: hidden;
              box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
            }}
            thead th {{
              position: sticky;
              top: 0;
              background: linear-gradient(135deg, #334155 0%, #475569 100%);
              color: #f8fafc;
              padding: 12px 8px;
              font-weight: bold;
              text-transform: uppercase;
              font-size: 0.9em;
              letter-spacing: 0.5px;
              border-bottom: 2px solid #3b82f6;
            }}
            td {{
              border: 1px solid #334155;
              padding: 10px 8px;
              vertical-align: top;
              font-size: 0.9em;
            }}
            tr:nth-child(even) {{ background: #334155; }}
            tr:nth-child(odd) {{ background: #1e293b; }}
            tr:hover {{
              background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%);
              color: #ffffff;
              transform: scale(1.01);
              transition: all 0.2s ease;
            }}
            .zero-hits {{
              background: linear-gradient(135deg, #dc2626 0%, #b91c1c 100%) !important;
              color: #ffffff !important;
            }}
            .allow-action {{
              color: #10b981;
              font-weight: bold;
            }}
            .deny-action {{
              color: #ef4444;
              font-weight: bold;
            }}
          </style>
        </head>
        <body>
          <div class="container">
            <h1>🔍 {APP_NAME}</h1>
            <p class="subtitle">📊 Policy Analysis Report • Generated: {now_iso()}</p>
            {html}
          </div>
        </body>
        </html>
        """
        with open(path, "w", encoding="utf-8") as f:
            f.write(template)
        return path

    @staticmethod
    def export_pdf(df: pd.DataFrame, path: str) -> str:
        doc = SimpleDocTemplate(path, pagesize=landscape(letter), leftMargin=18, rightMargin=18, topMargin=18, bottomMargin=18)
        styles = getSampleStyleSheet()
        story = []
        story.append(Paragraph(f"{APP_NAME} — Recommendations", styles['Title']))
        story.append(Paragraph(f"Generated: {now_iso()}", styles['Normal']))
        story.append(Spacer(1, 12))

        # Convert DataFrame to list of lists, ensuring all values are strings
        headers = list(df.columns)
        data = [headers]

        for _, row in df.iterrows():
            # Convert each value to string and handle None/NaN values
            row_data = []
            for col in headers:
                value = row.get(col)
                if pd.isna(value) or value is None:
                    row_data.append("")
                else:
                    # Convert to string and truncate if too long
                    str_value = str(value)
                    if len(str_value) > 50:
                        str_value = str_value[:47] + "..."
                    row_data.append(str_value)
            data.append(row_data)

        table = Table(data, repeatRows=1)
        style = TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.black),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('ALIGN', (0,0), (-1,0), 'CENTER'),
            ('GRID', (0,0), (-1,-1), 0.25, colors.grey),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('FONTSIZE', (0,0), (-1,-1), 8),  # Smaller font size to fit more data
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.lightgrey]),  # Alternating row colors
        ])
        table.setStyle(style)
        story.append(table)
        doc.build(story)
        return path


# -----------------------------
# Tkinter GUI
# -----------------------------
class App(tk.Tk):
    def __init__(self, load_settings=True):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1400x900")
        self.minsize(1100, 760)
        self.configure(bg="#0f172a")

        # Enhanced styling
        self.style = ttk.Style(self)
        self.style.theme_use('clam')

        # Configure modern dark theme
        self.style.configure('TLabel', background="#0f172a", foreground="#e2e8f0", font=('Segoe UI', 9))
        self.style.configure('TButton',
                           background="#3b82f6",
                           foreground="#ffffff",
                           font=('Segoe UI', 9, 'bold'),
                           borderwidth=0,
                           focuscolor='none')
        self.style.map('TButton',
                      background=[('active', '#2563eb'), ('pressed', '#1d4ed8')])

        self.style.configure('TEntry',
                           fieldbackground="#1e293b",
                           foreground="#e2e8f0",
                           borderwidth=1,
                           relief='flat')
        self.style.map('TEntry',
                      fieldbackground=[('focus', '#334155')])

        self.style.configure('TFrame', background="#0f172a")

        # Enhanced Treeview styling
        self.style.configure('Treeview',
                           background='#1e293b',
                           fieldbackground='#1e293b',
                           foreground='#e2e8f0',
                           font=('Segoe UI', 9),
                           rowheight=25)
        self.style.configure('Treeview.Heading',
                           background='#334155',
                           foreground='#f8fafc',
                           font=('Segoe UI', 9, 'bold'),
                           relief='flat')
        self.style.map('Treeview',
                      background=[('selected', '#3b82f6')],
                      foreground=[('selected', '#ffffff')])

        # Scrollbar styling
        self.style.configure('Vertical.TScrollbar',
                           background='#475569',
                           troughcolor='#1e293b',
                           width=12,
                           borderwidth=0,
                           relief='flat')
        self.style.configure('Horizontal.TScrollbar',
                           background='#475569',
                           troughcolor='#1e293b',
                           width=12,
                           borderwidth=0,
                           relief='flat')

        app_directory = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
        self.conf_path = os.path.join(app_directory, CONF_FILE)
        self.conf = read_conf(self.conf_path) if load_settings else {}
        if "api_key" in self.conf:
            self.conf.pop("api_key", None)
            write_conf(self.conf_path, self.conf)

        # Load configuration with defaults
        self.api_url_var = tk.StringVar(value=self.conf.get("api_url", "fw-mgmt.example.com"))
        self.api_key_var = tk.StringVar(value=os.environ.get("PANOS_API_KEY", ""))
        self.rulebase_var = tk.StringVar(value=self.conf.get("rulebase", "local"))
        self.ca_file_var = tk.StringVar(value=self.conf.get("ca_file", ""))
        self.timeout_var = tk.StringVar(value=str(self.conf.get("timeout", 30)))
        self._busy = False
        self._cancel = threading.Event()
        self._events = queue.Queue()
        self.result = None
        self._closing = False
        self.vsys_var = tk.StringVar(value=self.conf.get("vsys", "vsys1"))
        self.output_dir_var = tk.StringVar(value=self.conf.get("output_dir", os.getcwd()))
        self.csv_file_var = tk.StringVar(value=self.conf.get("csv_file", ""))

        # Handle mode conversion from old format to new format
        saved_mode = self.conf.get("mode", "api")
        if saved_mode == "api":
            self.mode_var = tk.StringVar(value="API Connection")
        elif saved_mode == "csv":
            self.mode_var = tk.StringVar(value="CSV Import")
        else:
            self.mode_var = tk.StringVar(value=saved_mode if saved_mode in ["API Connection", "CSV Import"] else "API Connection")

        # Load window geometry if saved
        saved_geometry = self.conf.get("window_geometry", "1400x900")
        try:
            self.geometry(saved_geometry)
        except tk.TclError:
            self.geometry("1400x900")

        # Bind window close event to save settings
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

        # Show configuration loaded message
        if self.conf:
            print(f"Configuration loaded from {self.conf_path}")
            if "last_saved" in self.conf:
                print(f"Last saved: {self.conf['last_saved']}")
        else:
            print("No existing configuration found, using defaults")

        # Check dependencies on startup
        print("\n=== Dependency Check ===")
        deps = check_dependencies()
        for dep in deps:
            print(dep)
        print("========================\n")

        self.df_rules: Optional[pd.DataFrame] = None
        self.df_final: Optional[pd.DataFrame] = None
        self.unused: List[RuleLike] = []
        self.shadows: List[ShadowFinding] = []
        self.merges: List[Proposal] = []

        self._build_ui()

        self.after(100, self._poll_events)
        # Initialize mode display
        self.on_mode_change()

    def _build_ui(self):
        # Main container with padding
        main_container = ttk.Frame(self)
        main_container.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # Title section
        title_frame = ttk.Frame(main_container)
        title_frame.pack(fill=tk.X, pady=(0, 20))
        title_label = ttk.Label(title_frame, text="PAN-OS Policy Evaluator",
                               font=('Segoe UI', 16, 'bold'))
        title_label.pack(anchor='w')

        # Mode selection
        mode_frame = ttk.Frame(main_container)
        mode_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Label(mode_frame, text="Analysis Mode:", width=12).pack(side=tk.LEFT)
        mode_combo = ttk.Combobox(mode_frame, textvariable=self.mode_var,
                                 values=["API Connection", "CSV Import"],
                                 state="readonly", width=15)
        mode_combo.pack(side=tk.LEFT, padx=(8, 20))
        mode_combo.bind('<<ComboboxSelected>>', self.on_mode_change)

        # Configuration section with better layout
        config_frame = ttk.Frame(main_container)
        config_frame.pack(fill=tk.X, pady=(0, 20))

        # API Configuration Frame
        self.api_config_frame = ttk.LabelFrame(config_frame, text="API Configuration")
        self.api_config_frame.pack(fill=tk.X, pady=(0, 12))

        # Row 1: API URL and API Key
        row1 = ttk.Frame(self.api_config_frame)
        row1.pack(fill=tk.X, pady=(8, 8), padx=8)

        ttk.Label(row1, text="API URL / Host:", width=12).pack(side=tk.LEFT)
        ttk.Entry(row1, textvariable=self.api_url_var, width=35).pack(side=tk.LEFT, padx=(8, 20))

        ttk.Label(row1, text="API Key:", width=8).pack(side=tk.LEFT)
        ttk.Entry(row1, textvariable=self.api_key_var, width=45, show="*").pack(side=tk.LEFT, padx=8)

        # Row 2: VSYS
        row2 = ttk.Frame(self.api_config_frame)
        row2.pack(fill=tk.X, pady=(0, 8), padx=8)

        ttk.Label(row2, text="VSYS / DG:", width=12).pack(side=tk.LEFT)
        ttk.Entry(row2, textvariable=self.vsys_var, width=20).pack(side=tk.LEFT, padx=(8, 20))
        ttk.Label(row2, text="Rulebase:").pack(side=tk.LEFT)
        ttk.Combobox(row2, textvariable=self.rulebase_var, values=["local", "pre", "post"], state="readonly", width=8).pack(side=tk.LEFT, padx=8)
        ttk.Label(row2, text="Timeout (s):").pack(side=tk.LEFT)
        ttk.Entry(row2, textvariable=self.timeout_var, width=5).pack(side=tk.LEFT, padx=8)
        ttk.Label(row2, text="Trusted CA (PEM):").pack(side=tk.LEFT)
        ttk.Entry(row2, textvariable=self.ca_file_var, width=25).pack(side=tk.LEFT, padx=8)
        ttk.Button(row2, text="Browse", command=self.choose_ca_file).pack(side=tk.LEFT)
        ttk.Label(self.api_config_frame, text="HTTPS certificate verification is required. API key is kept in memory only. Pre/post selects a Panorama device group.").pack(anchor="w", padx=8, pady=(0, 8))

        # CSV Configuration Frame
        self.csv_config_frame = ttk.LabelFrame(config_frame, text="CSV Import Configuration")
        self.csv_config_frame.pack(fill=tk.X, pady=(0, 12))

        csv_row = ttk.Frame(self.csv_config_frame)
        csv_row.pack(fill=tk.X, pady=8, padx=8)

        ttk.Label(csv_row, text="CSV File:", width=12).pack(side=tk.LEFT)
        csv_entry = ttk.Entry(csv_row, textvariable=self.csv_file_var, width=60)
        csv_entry.pack(side=tk.LEFT, padx=(8, 8))
        ttk.Button(csv_row, text="Browse", command=self.choose_csv_file, width=10).pack(side=tk.LEFT)

        # Output Folder Row
        output_row = ttk.Frame(config_frame)
        output_row.pack(fill=tk.X, pady=(0, 12))

        ttk.Label(output_row, text="Output Folder:", width=12).pack(side=tk.LEFT)
        out_entry = ttk.Entry(output_row, textvariable=self.output_dir_var, width=50)
        out_entry.pack(side=tk.LEFT, padx=(8, 8))
        ttk.Button(output_row, text="Browse", command=self.choose_output_dir, width=10).pack(side=tk.LEFT)

        # Button section with improved spacing
        button_frame = ttk.Frame(main_container)
        button_frame.pack(fill=tk.X, pady=(0, 20))

        # Common buttons
        ttk.Button(button_frame, text="💾 Save Config", command=self.save_conf, width=15).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(button_frame, text="⚙️ Show Config", command=self.show_config, width=12).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(button_frame, text="🔧 Check Deps", command=self.check_dependencies, width=12).pack(side=tk.LEFT, padx=(0, 10))

        # Mode-specific buttons
        self.api_test_button = ttk.Button(button_frame, text="🔌 Test API", command=self.test_api_connection, width=12)
        self.api_test_button.pack(side=tk.LEFT, padx=(0, 10))

        # Analysis button (changes text based on mode)
        self.analyze_button = ttk.Button(button_frame, text="🔍 Fetch & Analyze", command=self.run_analyze, width=18)
        self.analyze_button.pack(side=tk.LEFT, padx=(0, 10))
        self.cancel_button = ttk.Button(button_frame, text="Cancel", command=self.cancel_analysis, state="disabled", width=8)
        self.cancel_button.pack(side=tk.LEFT, padx=(0, 10))

        # Results buttons
        ttk.Button(button_frame, text="📊 Preview Summary", command=self.preview_summary, width=16).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(button_frame, text="📤 Export Reports", command=self.export_all, width=16).pack(side=tk.LEFT)

        # Status bar with better styling
        status_frame = ttk.Frame(main_container)
        status_frame.pack(fill=tk.X, pady=(0, 15))

        # Show configuration status
        config_status = self._get_config_status()
        self.status = tk.StringVar(value=f"Ready to analyze PAN-OS policies... | {config_status}")
        status_label = ttk.Label(status_frame, textvariable=self.status,
                                font=('Segoe UI', 9, 'italic'))
        status_label.pack(anchor='w')
        self.progress = ttk.Progressbar(status_frame, mode="indeterminate")
        self.progress.pack(fill=tk.X, pady=(6, 0))
        self.metrics_var = tk.StringVar(value="Read-only policy assessment · Import a CSV or connect to a management API")
        ttk.Label(main_container, textvariable=self.metrics_var, font=('Segoe UI', 11, 'bold')).pack(fill=tk.X, pady=(0, 10))
        filter_bar = ttk.Frame(main_container)
        filter_bar.pack(fill=tk.X, pady=(0, 10))
        self.search_var = tk.StringVar()
        self.severity_var = tk.StringVar(value="All severities")
        ttk.Label(filter_bar, text="Search rules and findings:").pack(side=tk.LEFT)
        ttk.Entry(filter_bar, textvariable=self.search_var, width=45).pack(side=tk.LEFT, padx=8)
        ttk.Combobox(filter_bar, textvariable=self.severity_var, values=["All severities", "High", "Medium", "Low", "Info"], state="readonly", width=16).pack(side=tk.LEFT)
        self.search_var.trace_add("write", self.apply_filters)
        self.severity_var.trace_add("write", self.apply_filters)

        # Results section with tabbed interface
        results_frame = ttk.Frame(main_container)
        results_frame.pack(fill=tk.BOTH, expand=True)

        # Create notebook for tabs
        self.notebook = ttk.Notebook(results_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        self.findings_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.findings_frame, text="Findings & Evidence")
        self.findings_tree = ttk.Treeview(self.findings_frame,
            columns=("severity", "category", "scope", "position", "rule", "evidence"), show="headings", height=9)
        findings_scroll = ttk.Scrollbar(self.findings_frame, command=self.findings_tree.yview)
        findings_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.findings_tree.configure(yscrollcommand=findings_scroll.set)
        for column, title, width in [("severity", "Severity", 85), ("category", "Category", 180), ("scope", "Scope", 140),
                                     ("position", "Position", 70), ("rule", "Rule", 230), ("evidence", "Evidence", 400)]:
            self.findings_tree.heading(column, text=title, command=lambda c=column: self.sort_findings(c))
            self.findings_tree.column(column, width=width, minwidth=60)
        for severity, color in [("High", "#fca5a5"), ("Medium", "#fcd34d"), ("Low", "#93c5fd"), ("Info", "#cbd5e1")]:
            self.findings_tree.tag_configure(severity, foreground=color)
        self.findings_tree.pack(fill=tk.BOTH, expand=True)
        self.findings_tree.bind("<<TreeviewSelect>>", self.show_finding)
        self.finding_detail = tk.Text(self.findings_frame, height=8, wrap="word", bg="#172033", fg="#e2e8f0", relief="flat", font=('Segoe UI', 10))
        self.finding_detail.insert("1.0", "Select a finding to inspect its evidence, confidence and recommended review.")
        self.finding_detail.configure(state="disabled")
        self.finding_detail.pack(fill=tk.X, padx=8, pady=8)

        # Analysis Tab
        analysis_frame = ttk.Frame(self.notebook)
        self.notebook.add(analysis_frame, text="Analysis")

        # Create treeview with scrollbars for Analysis tab
        tree_frame = ttk.Frame(analysis_frame)
        tree_frame.pack(fill=tk.BOTH, expand=True)

        # Vertical scrollbar
        v_scrollbar = ttk.Scrollbar(tree_frame, orient="vertical")
        v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Horizontal scrollbar
        h_scrollbar = ttk.Scrollbar(tree_frame, orient="horizontal")
        h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)

        # Treeview with all CSV columns
        self.tree = ttk.Treeview(tree_frame,
                                 columns=("pos","name","tags","type","src_zone","src_addr","src_user","src_dev",
                                         "dst_zone","dst_addr","dst_dev","app","svc","action","profile","options",
                                         "hits","last_hit","first_hit","apps_seen","days_no_apps","modified","created","rec"),
                                 show='headings',
                                 height=20,
                                 yscrollcommand=v_scrollbar.set,
                                 xscrollcommand=h_scrollbar.set)

        # Configure scrollbars
        v_scrollbar.config(command=self.tree.yview)
        h_scrollbar.config(command=self.tree.xview)

        # Complete column configuration matching CSV structure
        columns_config = [
            ("pos", "Position", 80),
            ("name", "Name", 200),
            ("tags", "Tags", 150),
            ("type", "Type", 100),
            ("src_zone", "Source Zone", 120),
            ("src_addr", "Source Address", 150),
            ("src_user", "Source User", 120),
            ("src_dev", "Source Device", 120),
            ("dst_zone", "Dest Zone", 120),
            ("dst_addr", "Dest Address", 150),
            ("dst_dev", "Dest Device", 120),
            ("app", "Application", 120),
            ("svc", "Service", 120),
            ("action", "Action", 80),
            ("profile", "Profile", 150),
            ("options", "Options", 150),
            ("hits", "Hit Count", 100),
            ("last_hit", "Last Hit", 120),
            ("first_hit", "First Hit", 120),
            ("apps_seen", "Apps Seen", 100),
            ("days_no_apps", "Days No Apps", 120),
            ("modified", "Modified", 120),
            ("created", "Created", 120),
            ("rec", "Recommendation", 300)
        ]

        for col_id, col_name, width in columns_config:
            self.tree.heading(col_id, text=col_name)
            self.tree.column(col_id, width=width, anchor='w', minwidth=50)

        self.tree.pack(fill=tk.BOTH, expand=True)
        self.tree.bind("<Double-1>", self.show_rule_details)

        # Add alternating row colors
        self.tree.tag_configure('oddrow', background='#1e293b')
        self.tree.tag_configure('evenrow', background='#334155')

        # Overview Tab
        overview_frame = ttk.Frame(self.notebook)
        self.notebook.add(overview_frame, text="Overview")

        # Create treeview for Overview tab
        overview_tree_frame = ttk.Frame(overview_frame)
        overview_tree_frame.pack(fill=tk.BOTH, expand=True)

        # Vertical scrollbar for overview
        ov_v_scrollbar = ttk.Scrollbar(overview_tree_frame, orient="vertical")
        ov_v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Horizontal scrollbar for overview
        ov_h_scrollbar = ttk.Scrollbar(overview_tree_frame, orient="horizontal")
        ov_h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)

        # Overview treeview
        self.overview_tree = ttk.Treeview(overview_tree_frame,
                                        columns=("category", "metric", "value", "description"),
                                        show='headings',
                                        height=20,
                                        yscrollcommand=ov_v_scrollbar.set,
                                        xscrollcommand=ov_h_scrollbar.set)

        # Configure scrollbars
        ov_v_scrollbar.config(command=self.overview_tree.yview)
        ov_h_scrollbar.config(command=self.overview_tree.xview)

        # Configure overview columns
        self.overview_tree.heading("category", text="Category")
        self.overview_tree.heading("metric", text="Metric")
        self.overview_tree.heading("value", text="Value")
        self.overview_tree.heading("description", text="Description")

        self.overview_tree.column("category", width=150, anchor='w')
        self.overview_tree.column("metric", width=200, anchor='w')
        self.overview_tree.column("value", width=100, anchor='w')
        self.overview_tree.column("description", width=300, anchor='w')

        self.overview_tree.pack(fill=tk.BOTH, expand=True)

        # Add alternating row colors for overview
        self.overview_tree.tag_configure('oddrow', background='#1e293b')
        self.overview_tree.tag_configure('evenrow', background='#334155')
        merge_frame = ttk.Frame(self.notebook)
        self.notebook.add(merge_frame, text="Merge Candidates")
        ttk.Label(merge_frame, text="Candidates require review against the complete effective policy. Double-click for full details.").pack(anchor="w", padx=8, pady=8)
        self.merge_tree = ttk.Treeview(merge_frame, columns=("scope", "rules", "confidence", "reason"), show="headings")
        merge_scroll = ttk.Scrollbar(merge_frame, command=self.merge_tree.yview)
        merge_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.merge_tree.configure(yscrollcommand=merge_scroll.set)
        for key, label, width in [("scope", "Scope", 150), ("rules", "Source rules", 350), ("confidence", "Confidence", 100), ("reason", "Ordering assessment", 500)]:
            self.merge_tree.heading(key, text=label)
            self.merge_tree.column(key, width=width)
        self.merge_tree.pack(fill=tk.BOTH, expand=True)
        self.merge_tree.bind("<Double-1>", self.show_merge_details)

    def choose_ca_file(self):
        path = filedialog.askopenfilename(title="Trusted CA certificate bundle", filetypes=[("PEM certificates", "*.pem"), ("All files", "*.*")])
        if path:
            self.ca_file_var.set(path)

    def choose_output_dir(self):
        d = filedialog.askdirectory(initialdir=self.output_dir_var.get() or os.getcwd())
        if d:
            self.output_dir_var.set(d)

    def choose_csv_file(self):
        """Choose a CSV file for import"""
        f = filedialog.askopenfilename(
            title="Select CSV Export File",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialdir=os.path.dirname(self.csv_file_var.get()) if self.csv_file_var.get() else os.getcwd()
        )
        if f:
            self.csv_file_var.set(f)

    def on_mode_change(self, event=None):
        """Handle mode change between API and CSV"""
        mode = self.mode_var.get()
        if mode == "API Connection":
            self.api_config_frame.pack(fill=tk.X, pady=(0, 12))
            self.csv_config_frame.pack_forget()
            self.api_test_button.config(state='normal')
            self.analyze_button.config(text="🔍 Fetch & Analyze")
        else:  # CSV Import
            self.api_config_frame.pack_forget()
            self.csv_config_frame.pack(fill=tk.X, pady=(0, 12))
            self.api_test_button.config(state='disabled')
            self.analyze_button.config(text="📁 Import & Analyze")

        # Update status
        self._update_status_for_mode()

    def _update_status_for_mode(self):
        """Update status bar based on current mode"""
        mode = self.mode_var.get()
        if mode == "API Connection":
            config_status = self._get_config_status()
            self.status.set(f"Ready to analyze via API... | {config_status}")
        else:
            csv_file = self.csv_file_var.get().strip()
            if csv_file:
                filename = os.path.basename(csv_file)
                self.status.set(f"Ready to analyze CSV file: {filename}")
            else:
                self.status.set("Ready to analyze CSV file... | Select CSV file")

    def save_conf(self):
        """Save current configuration to file"""
        # Convert mode to save format
        mode = self.mode_var.get()
        if mode == "API Connection":
            save_mode = "api"
        elif mode == "CSV Import":
            save_mode = "csv"
        else:
            save_mode = mode

        data = {
            "api_url": self.api_url_var.get().strip(),
            "vsys": self.vsys_var.get().strip(),
            "rulebase": self.rulebase_var.get(),
            "ca_file": self.ca_file_var.get().strip(),
            "timeout": self.timeout_var.get(),
            "output_dir": self.output_dir_var.get().strip(),
            "csv_file": self.csv_file_var.get().strip(),
            "mode": save_mode,
            "window_geometry": self.geometry(),
            "last_saved": now_iso(),
        }
        write_conf(self.conf_path, data)
        # Update the configuration object
        self.conf = data
        # Update status bar
        self._update_status_for_mode()
        self.status.set(f"✅ Configuration saved to {self.conf_path}")

    def on_closing(self):
        """Handle application closing - save settings automatically"""
        try:
            # Convert mode to save format
            mode = self.mode_var.get()
            if mode == "API Connection":
                save_mode = "api"
            elif mode == "CSV Import":
                save_mode = "csv"
            else:
                save_mode = mode

            # Auto-save current settings
            data = {
                "api_url": self.api_url_var.get().strip(),
                "vsys": self.vsys_var.get().strip(),
                "rulebase": self.rulebase_var.get(),
                "ca_file": self.ca_file_var.get().strip(),
                "timeout": self.timeout_var.get(),
                "output_dir": self.output_dir_var.get().strip(),
                "csv_file": self.csv_file_var.get().strip(),
                "mode": save_mode,
                "window_geometry": self.geometry(),
                "last_saved": now_iso(),
            }
            write_conf(self.conf_path, data)
            print(f"Settings auto-saved to {self.conf_path}")
        except Exception as e:
            print(f"Warning: Could not auto-save settings: {e}")

        self._closing = True
        self._cancel.set()
        self.destroy()

    def _get_config_status(self) -> str:
        """Get a human-readable status of the current configuration"""
        mode = self.mode_var.get()
        api_url = self.api_url_var.get().strip()
        api_key = self.api_key_var.get().strip()
        vsys = self.vsys_var.get().strip()
        csv_file = self.csv_file_var.get().strip()
        output_dir = self.output_dir_var.get().strip()

        status_parts = []

        # Mode status
        status_parts.append(f"Mode: {mode}")

        if mode == "API Connection":
            if api_url and api_url != "fw-mgmt.example.com":
                status_parts.append(f"API: {api_url}")
            else:
                status_parts.append("API: Not configured")

            if api_key:
                status_parts.append("Key: Set")
            else:
                status_parts.append("Key: Not set")

            if vsys and vsys != "vsys1":
                status_parts.append(f"VSYS: {vsys}")
            else:
                status_parts.append("VSYS: Default")
        else:  # CSV Import
            if csv_file:
                filename = os.path.basename(csv_file)
                status_parts.append(f"CSV: {filename}")
            else:
                status_parts.append("CSV: Not selected")

        if output_dir and output_dir != os.getcwd():
            status_parts.append(f"Output: {os.path.basename(output_dir)}")
        else:
            status_parts.append("Output: Current directory")

        # Add last saved info if available
        if "last_saved" in self.conf:
            status_parts.append(f"Last saved: {self.conf['last_saved']}")

        return " | ".join(status_parts)

    def show_config(self):
        """Show current configuration in a popup window"""
        config_text = f"""Current Configuration
====================

Analysis Mode: {self.mode_var.get()}

API Configuration:
API URL: {self.api_url_var.get().strip() or 'Not set'}
API Key: {'*' * min(len(self.api_key_var.get()), 8) + '...' if self.api_key_var.get() else 'Not set'}
VSYS: {self.vsys_var.get().strip() or 'vsys1'}

CSV Configuration:
CSV File: {self.csv_file_var.get().strip() or 'Not set'}

General Configuration:
Output Directory: {self.output_dir_var.get().strip() or os.getcwd()}
Window Geometry: {self.geometry()}

Configuration File: {self.conf_path}
Last Saved: {self.conf.get('last_saved', 'Never')}

Configuration Status:
{self._get_config_status()}
"""

        # Create popup window
        config_window = tk.Toplevel(self)
        config_window.title("Current Configuration")
        config_window.geometry("600x400")
        config_window.configure(bg="#0f172a")
        config_window.transient(self)
        config_window.grab_set()

        # Main container
        main_container = ttk.Frame(config_window)
        main_container.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # Title
        title_label = ttk.Label(main_container, text="⚙️ Current Configuration",
                               font=('Segoe UI', 14, 'bold'))
        title_label.pack(anchor='w', pady=(0, 15))

        # Text area with scrollbars
        text_frame = ttk.Frame(main_container)
        text_frame.pack(fill=tk.BOTH, expand=True)

        # Scrollbars
        v_scrollbar = ttk.Scrollbar(text_frame)
        v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        h_scrollbar = ttk.Scrollbar(text_frame, orient="horizontal")
        h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)

        # Text widget
        txt = tk.Text(text_frame,
                     wrap='word',
                     bg="#1e293b",
                     fg="#e2e8f0",
                     font=('Consolas', 10),
                     insertbackground="#e2e8f0",
                     selectbackground="#3b82f6",
                     yscrollcommand=v_scrollbar.set,
                     xscrollcommand=h_scrollbar.set)

        v_scrollbar.config(command=txt.yview)
        h_scrollbar.config(command=txt.xview)

        txt.insert('1.0', config_text)
        txt.config(state='disabled')
        txt.pack(fill=tk.BOTH, expand=True)

        # Close button
        button_frame = ttk.Frame(main_container)
        button_frame.pack(fill=tk.X, pady=(15, 0))

        ttk.Button(button_frame, text="Close", command=config_window.destroy, width=10).pack(side=tk.RIGHT)

    def check_dependencies(self):
        """Check and display dependency status"""

        issues = check_dependencies()

        # Create popup window
        deps_window = tk.Toplevel(self)
        deps_window.title("Dependency Check")
        deps_window.geometry("500x400")
        deps_window.configure(bg="#0f172a")
        deps_window.transient(self)
        deps_window.grab_set()

        # Main container
        main_container = ttk.Frame(deps_window)
        main_container.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # Title
        title_label = ttk.Label(main_container, text="🔧 Dependency Check",
                               font=('Segoe UI', 14, 'bold'))
        title_label.pack(anchor='w', pady=(0, 15))

        # Text area
        text_frame = ttk.Frame(main_container)
        text_frame.pack(fill=tk.BOTH, expand=True)

        # Scrollbar
        v_scrollbar = ttk.Scrollbar(text_frame)
        v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Text widget
        txt = tk.Text(text_frame,
                     wrap='word',
                     bg="#1e293b",
                     fg="#e2e8f0",
                     font=('Consolas', 10),
                     insertbackground="#e2e8f0",
                     selectbackground="#3b82f6",
                     yscrollcommand=v_scrollbar.set)

        v_scrollbar.config(command=txt.yview)

        # Add dependency information
        txt.insert('1.0', "Dependency Status:\n")
        txt.insert('2.0', "=" * 50 + "\n\n")

        for issue in issues:
            txt.insert(tk.END, f"{issue}\n")

        txt.insert(tk.END, "\n" + "=" * 50 + "\n")
        txt.insert(tk.END, "\nIf any dependencies are missing, install them with:\n")
        txt.insert(tk.END, "pip install -r requirements.txt\n")

        txt.config(state='disabled')
        txt.pack(fill=tk.BOTH, expand=True)

        # Close button
        button_frame = ttk.Frame(main_container)
        button_frame.pack(fill=tk.X, pady=(15, 0))

        ttk.Button(button_frame, text="Close", command=deps_window.destroy, width=10).pack(side=tk.RIGHT)

    def test_api_connection(self):
        self.run_analyze(test_only=True)

    def run_analyze(self, test_only=False):
        if self._busy:
            return
        mode = self.mode_var.get()
        try:
            if mode == "API Connection":
                client = PanOSReader(self.api_url_var.get(), self.api_key_var.get(),
                    self.vsys_var.get().strip() or "vsys1", rulebase=self.rulebase_var.get(),
                    ca_file=self.ca_file_var.get().strip() or None, timeout=float(self.timeout_var.get()),
                    cancel=self._cancel)
                source = f"API: {client.endpoint} | {client.vsys}/{client.rulebase} | running configuration"
            else:
                if not os.path.isfile(self.csv_file_var.get()):
                    raise ValueError("Select an existing CSV policy export.")
                client = CSVReader(self.csv_file_var.get())
                source = "CSV: " + os.path.basename(self.csv_file_var.get())
        except (ValueError, OSError) as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self._set_busy(True)
        self._cancel.clear()
        self.status.set("Reading selected policy scope…" if mode == "API Connection" else "Validating CSV…")
        def worker():
            try:
                rules = client.fetch_rules()
                if test_only:
                    self._events.put(("test", f"Read access verified: {len(rules)} rules in the selected scope."))
                    return
                hits = client.fetch_hit_counts()
                self._events.put(("progress", "Evaluating policy and building evidence…"))
                result = analyze(rules, hits, source, client.warnings, self._cancel)
                self._events.put(("result", result))
            except AnalysisCancelled:
                self._events.put(("cancelled", "Analysis cancelled. Previous results retained."))
            except Exception as exc:
                message = str(exc)
                if mode == "API Connection":
                    message = message.replace(client._api_key, "[redacted]")
                self._events.put(("error", message))
        threading.Thread(target=worker, daemon=True).start()

    def _set_busy(self, busy):
        self._busy = busy
        self.analyze_button.configure(state="disabled" if busy else "normal")
        self.api_test_button.configure(state="disabled" if busy or self.mode_var.get() != "API Connection" else "normal")
        self.cancel_button.configure(state="normal" if busy else "disabled")
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()

    def cancel_analysis(self):
        self._cancel.set()
        self.status.set("Cancelling… an active HTTPS request may take up to its configured timeout.")

    def _poll_events(self):
        if self._closing:
            return
        try:
            while True:
                kind, payload = self._events.get_nowait()
                if kind == "progress":
                    self.status.set(payload)
                    continue
                self._set_busy(False)
                if self._cancel.is_set() and kind in {"result", "test"}:
                    self.status.set("Analysis cancelled. Previous results retained.")
                elif kind == "result":
                    self._apply_result(payload)
                elif kind == "error":
                    self.status.set("Analysis failed. Previous results retained.")
                    messagebox.showerror(APP_NAME, payload)
                elif kind == "export":
                    self.status.set(f"Audit bundle exported to {payload}")
                    messagebox.showinfo(APP_NAME, f"Exported audit bundle:\n{payload}\n\nHTML, JSON, CSV, XLSX and SHA-256 manifest.")
                else:
                    self.status.set(payload)
        except queue.Empty:
            pass
        finally:
            if not self._closing:
                self.after(100, self._poll_events)

    def _process_analysis_results(self, rules, hits, source):
        self._apply_result(analyze(rules, hits, source))

    def _apply_result(self, result):
        self.result = result
        self.df_rules = pd.DataFrame([r.to_row() for r in result.rules])
        self.shadows, self.merges = result.shadows, result.merges
        for item in self.merge_tree.get_children():
            self.merge_tree.delete(item)
        for index, proposal in enumerate(result.merges):
            self.merge_tree.insert('', 'end', iid=str(index), values=(proposal.scope, ", ".join(proposal.source_rules),
                proposal.confidence, proposal.order_reason or "No potentially overlapping intervening rules in the supplied scope"))
        self.unused = [r for r in result.rules if not r.disabled and r.hits_total == 0]
        self.df_final = self.df_rules.copy()
        recs = {}
        for f in result.findings:
            recs.setdefault((f.scope, f.position), []).append(f"{f.category}: {f.recommendation}")
        if not self.df_final.empty:
            self.df_final["Recommendation"] = [" | ".join(recs.get((f"{r.scope}/{r.location or 'local'}", r.position), [])) for r in result.rules]
        else:
            self.df_final = pd.DataFrame(columns=Exporter.HEADER_ORDER)
        self.apply_filters()
        self.populate_overview(result.rules, result.shadows, result.merges, result.metadata["source"])
        for metric, value, explanation in [
            ("Counter coverage", f"{result.metadata['known_counters']}/{len(result.rules)}", "Known counters; missing counters are never treated as zero"),
            ("Snapshot SHA-256", result.metadata['snapshot_sha256'], "Fingerprint of normalized rules and counters"),
            ("Scope limitation", "Selected rulebase", result.metadata['scope_note']),
        ]:
            self.overview_tree.insert('', 'end', values=("Evidence", metric, value, explanation))
        for warning in result.warnings:
            self.overview_tree.insert('', 'end', values=("Data quality", "Warning", "Review", warning))
        high = sum(f.severity == "High" for f in result.findings)
        self.metrics_var.set(f"{len(result.rules)} rules   |   {high} high severity   |   {len(result.findings)} findings   |   {len(result.merges)} merge candidates   |   {result.metadata['known_counters']}/{len(result.rules)} counters known")
        self.status.set(f"Analysis complete · {len(result.warnings)} data quality notices · Selected scope only; review Overview for limitations.")
        self.notebook.select(self.findings_frame)

    def apply_filters(self, *_):
        if self.result is None:
            return
        query, severity = self.search_var.get().casefold(), self.severity_var.get()
        for item in self.findings_tree.get_children():
            self.findings_tree.delete(item)
        for index, f in enumerate(self.result.findings):
            if severity != "All severities" and f.severity != severity:
                continue
            if query and query not in " ".join(map(str, asdict(f).values())).casefold():
                continue
            self.findings_tree.insert('', 'end', iid=str(index), values=(f.severity, f.category, f.scope, f.position, f.rule, f.evidence), tags=(f.severity,))
        frame = self.df_final
        if frame is not None and not frame.empty:
            mask = frame.astype(str).apply(lambda column: column.str.casefold().str.contains(query, regex=False)).any(axis=1)
            frame = frame.loc[mask]
        self.populate_tree(frame)

    def show_finding(self, _event=None):
        selection = self.findings_tree.selection()
        if not selection or self.result is None:
            return
        f = self.result.findings[int(selection[0])]
        text = (f"{f.severity.upper()} · {f.category} · {f.rule} (position {f.position})\n"
                f"Scope: {f.scope}    Confidence: {f.confidence}    Finding ID: {f.id}\n\n"
                f"Evidence\n{f.evidence}\n\nRecommended review\n{f.recommendation}")
        self.finding_detail.configure(state="normal")
        self.finding_detail.delete("1.0", tk.END)
        self.finding_detail.insert("1.0", text)
        self.finding_detail.configure(state="disabled")

    def sort_findings(self, column, reverse=False):
        rows = [(self.findings_tree.set(item, column), item) for item in self.findings_tree.get_children()]
        rank = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
        rows.sort(key=lambda row: int(row[0]) if column == "position" else rank.get(row[0], 9) if column == "severity" else row[0].casefold(), reverse=reverse)
        for index, (_, item) in enumerate(rows):
            self.findings_tree.move(item, '', index)
        self.findings_tree.heading(column, command=lambda: self.sort_findings(column, not reverse))

    def populate_tree(self, df: Optional[pd.DataFrame]):
        self._visible_rules = {}
        for row in self.tree.get_children():
            self.tree.delete(row)
        if df is None or df.empty:
            return

        for idx, (_, r) in enumerate(df.iterrows()):
            # Apply alternating row colors
            tag = 'evenrow' if idx % 2 == 0 else 'oddrow'

            # Format hits for better display
            hits = r.get("Rule Usage Hit Count", r.get("Hits"))
            hits = None if pd.isna(hits) else hits
            if hits is not None and hits == 0:
                hits_display = "0 ⚠️"
            elif hits is not None:
                hits_display = str(hits)
            else:
                hits_display = "N/A"

            # Format action with colors
            action = r.get("Action", "")
            if action.lower() == "deny":
                action_display = f"❌ {action}"
            elif action.lower() == "allow":
                action_display = f"✅ {action}"
            else:
                action_display = action

            # Truncate long values for display
            def truncate(value, max_len=50):
                if value and len(str(value)) > max_len:
                    return str(value)[:max_len] + "..."
                return str(value) if value else ""

            item = self.tree.insert('', 'end', values=(
                r.get("Position"),
                truncate(r.get("Name")),
                truncate(r.get("Tags")),
                r.get("Type"),
                truncate(r.get("Source Zone")),
                truncate(r.get("Source Address")),
                truncate(r.get("Source User")),
                truncate(r.get("Source Device")),
                truncate(r.get("Destination Zone")),
                truncate(r.get("Destination Address")),
                truncate(r.get("Destination Device")),
                truncate(r.get("Application")),
                truncate(r.get("Service")),
                action_display,
                truncate(r.get("Profile")),
                truncate(r.get("Options")),
                hits_display,
                truncate(r.get("Rule Usage Last Hit")),
                truncate(r.get("Rule Usage First Hit")),
                truncate(r.get("Rule Usage Apps Seen")),
                truncate(r.get("Days With No New Apps")),
                truncate(r.get("Modified")),
                truncate(r.get("Created")),
                truncate(r.get("Recommendation"), 100)
            ), tags=(tag,))
            self._visible_rules[item] = r.to_dict()

    def show_rule_details(self, _event=None):
        selection = self.tree.selection()
        if selection:
            row = self._visible_rules.get(selection[0], {})
            Summary(self, "\n\n".join(f"{key}\n{value}" for key, value in row.items()))

    def show_merge_details(self, _event=None):
        selection = self.merge_tree.selection()
        if selection and self.result is not None:
            proposal = self.result.merges[int(selection[0])]
            Summary(self, "\n\n".join(f"{key}\n{value}" for key, value in asdict(proposal).items()))

    def populate_overview(self, rules: List[RuleLike], shadows: List[ShadowFinding], merges: List[Proposal], source: str):
        """Populate the overview tab with system details and analytics"""
        for row in self.overview_tree.get_children():
            self.overview_tree.delete(row)

        if not rules:
            return

        # Calculate analytics
        total_rules = len(rules)
        disabled_rules = sum(1 for r in rules if r.disabled)
        enabled_rules = total_rules - disabled_rules
        allow_rules = sum(1 for r in rules if r.action.lower() == 'allow')
        deny_rules = sum(1 for r in rules if r.action.lower() in ['deny', 'drop'])
        zero_hit_rules = sum(1 for r in rules if r.hits_total == 0)
        total_hits = sum(r.hits_total or 0 for r in rules)
        avg_hits = total_hits / total_rules if total_rules > 0 else 0

        # Get unique values for diversity metrics
        unique_apps = set()
        unique_services = set()
        unique_sources = set()
        unique_destinations = set()
        unique_zones = set()

        for rule in rules:
            unique_apps.update(rule.application)
            unique_services.update(rule.service)
            unique_sources.update(rule.source)
            unique_destinations.update(rule.destination)
            unique_zones.update(rule.fromzone + rule.tozone)

        # Remove 'any' from counts for meaningful metrics
        unique_apps.discard('any')
        unique_services.discard('any')
        unique_sources.discard('any')
        unique_destinations.discard('any')
        unique_zones.discard('any')

        # Overview data
        overview_data = [
            # System Information
            ("System", "Analysis Source", source, "Data source for this analysis"),
            ("System", "Analysis Date", now_iso(), "When this analysis was performed"),
            ("System", "Total Rules", str(total_rules), "Total number of security rules"),
            ("System", "Enabled Rules", str(enabled_rules), "Number of enabled rules"),
            ("System", "Disabled Rules", str(disabled_rules), "Number of disabled rules"),

            # Rule Actions
            ("Actions", "Allow Rules", str(allow_rules), "Rules that allow traffic"),
            ("Actions", "Deny/Drop Rules", str(deny_rules), "Rules that deny or drop traffic"),
            ("Actions", "Allow Percentage", f"{(allow_rules/total_rules*100):.1f}%" if total_rules > 0 else "0%", "Percentage of rules that allow traffic"),

            # Hit Count Analytics
            ("Hit Counts", "Zero Hit Rules", str(zero_hit_rules), "Rules with no traffic hits"),
            ("Hit Counts", "Zero Hit Percentage", f"{(zero_hit_rules/total_rules*100):.1f}%" if total_rules > 0 else "0%", "Percentage of rules with no hits"),
            ("Hit Counts", "Total Hits", str(total_hits), "Sum of all rule hit counts"),
            ("Hit Counts", "Average Hits", f"{avg_hits:.1f}", "Average hits per rule"),

            # Diversity Metrics
            ("Diversity", "Unique Applications", str(len(unique_apps)), "Number of unique applications referenced"),
            ("Diversity", "Unique Services", str(len(unique_services)), "Number of unique services referenced"),
            ("Diversity", "Unique Sources", str(len(unique_sources)), "Number of unique source addresses"),
            ("Diversity", "Unique Destinations", str(len(unique_destinations)), "Number of unique destination addresses"),
            ("Diversity", "Unique Zones", str(len(unique_zones)), "Number of unique zones referenced"),

            # Analysis Results
            ("Analysis", "Shadowed Rules", str(len(shadows)), "Rules that are shadowed by earlier rules"),
            ("Analysis", "Merge Groups", str(len(merges)), "Groups of rules that could be merged"),
            ("Analysis", "Shadowed Percentage", f"{(len(shadows)/total_rules*100):.1f}%" if total_rules > 0 else "0%", "Percentage of rules that are shadowed"),

            # Recommendations
            ("Recommendations", "Usage Review", str(zero_hit_rules), "Verify counter window, resets and business cycles before any change"),
            ("Recommendations", "Merge Candidates", str(sum(len(m.source_rules) for m in merges)), "Total rules involved in merge proposals"),
            ("Recommendations", "Review Required", str(len(shadows) + len(merges)), "Rules requiring manual review"),
        ]

        # Insert data with alternating row colors
        for idx, (category, metric, value, description) in enumerate(overview_data):
            tag = 'evenrow' if idx % 2 == 0 else 'oddrow'
            self.overview_tree.insert('', 'end', values=(category, metric, value, description), tags=(tag,))

    def preview_summary(self):
        if self.df_final is None:
            messagebox.showinfo(APP_NAME, "Run analysis first.")
            return
        # Build a small textual summary
        head = self.df_final[["Position","Name","Action","Rule Usage Hit Count","Recommendation"]].head(25)
        txt = tabulate(head, headers='keys', tablefmt='github', showindex=False)
        Summary(self, txt)

    def export_all(self):
        if self.result is None:
            messagebox.showinfo(APP_NAME, "Run analysis first.")
            return
        if self._busy:
            return
        output = self.output_dir_var.get().strip() or os.getcwd()
        result = self.result
        self._set_busy(True)
        self.cancel_button.configure(state="disabled")
        self.status.set("Writing audit bundle…")
        def worker():
            try:
                from reporting import export_audit_bundle
                path = export_audit_bundle(result, output)
                self._events.put(("export", str(path)))
            except Exception as exc:
                self._events.put(("error", f"Export failed: {exc}"))
        threading.Thread(target=worker, daemon=True).start()


class Summary(tk.Toplevel):
    def __init__(self, parent: App, text: str):
        super().__init__(parent)
        self.title("Preview Summary")
        self.geometry("1000x700")
        self.configure(bg="#0f172a")

        # Title
        title_label = ttk.Label(self, text="Analysis Summary",
                               font=('Segoe UI', 14, 'bold'))
        title_label.pack(anchor='w', padx=20, pady=(20, 10))

        # Text area with scrollbars
        text_frame = ttk.Frame(self)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 20))

        # Vertical scrollbar
        v_scrollbar = ttk.Scrollbar(text_frame)
        v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Horizontal scrollbar
        h_scrollbar = ttk.Scrollbar(text_frame, orient="horizontal")
        h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)

        # Text widget
        txt = tk.Text(text_frame,
                     wrap='none',
                     bg="#1e293b",
                     fg="#e2e8f0",
                     font=('Consolas', 9),
                     insertbackground="#e2e8f0",
                     selectbackground="#3b82f6",
                     yscrollcommand=v_scrollbar.set,
                     xscrollcommand=h_scrollbar.set)

        v_scrollbar.config(command=txt.yview)
        h_scrollbar.config(command=txt.xview)

        txt.insert('1.0', text)
        txt.config(state='disabled')
        txt.pack(fill=tk.BOTH, expand=True)


# -----------------------------
# Main
# -----------------------------
if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--self-test":
        from self_check import run
        raise SystemExit(run(App, sys.argv[2]))
    else:
        app = App()
        app.mainloop()
