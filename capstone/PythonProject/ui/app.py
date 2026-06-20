import json
import hashlib
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import List, Optional
from collections import defaultdict
from datetime import datetime
import os

from parser.loader import load_events
from detectors.rules import run_all_rules
from correlation.grouping import group_alerts_into_incidents
from ai.anomaly import run_anomaly_detection
from ai.alerts import build_ai_anomaly_alerts
from core.models import Incident, Alert, LogEvent


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Log Incident Analyzer")
        self.geometry("1300x700")

        self.file_path: Optional[str] = None
        self.events: List[LogEvent] = []
        self.alerts: List[Alert] = []
        self.ai_alerts: List[Alert] = []
        self.incidents: List[Incident] = []
        self.anomaly_results = {}

        self.tree_item_to_incident: dict[str, Incident] = {}
        self.sort_state: dict[str, bool] = {}

        top = tk.Frame(self)
        top.pack(fill="x")

        tk.Button(top, text="Load Log File", command=self.load_file).pack(side="left", padx=5, pady=5)
        tk.Button(top, text="Run Analysis", command=self.run_analysis).pack(side="left", padx=5, pady=5)
        tk.Button(top, text="Export Analysis", command=self.export_analysis).pack(side="left", padx=5, pady=5)
        tk.Button(top, text="Verify Export", command=self.verify_export).pack(side="left", padx=5, pady=5)

        main = tk.Frame(self)
        main.pack(fill="both", expand=True)

        # -----------------------------
        # Left panel: incidents table
        # -----------------------------
        left_frame = tk.Frame(main)
        left_frame.pack(side="left", fill="y", padx=5, pady=5)

        columns = ("score", "ai_score", "type", "ip", "count")
        self.tree = ttk.Treeview(
            left_frame,
            columns=columns,
            show="headings",
            height=28
        )

        self.tree.heading("score", text="Score", command=lambda: self.sort_tree("score"))
        self.tree.heading("ai_score", text="AI Score", command=lambda: self.sort_tree("ai_score"))
        self.tree.heading("type", text="Type", command=lambda: self.sort_tree("type"))
        self.tree.heading("ip", text="IP Address", command=lambda: self.sort_tree("ip"))
        self.tree.heading("count", text="Count", command=lambda: self.sort_tree("count"))

        self.tree.column("score", width=80, anchor="center")
        self.tree.column("ai_score", width=90, anchor="center")
        self.tree.column("type", width=190, anchor="w")
        self.tree.column("ip", width=160, anchor="w")
        self.tree.column("count", width=80, anchor="center")

        self.tree.pack(side="left", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        tree_scroll = tk.Scrollbar(left_frame, command=self.tree.yview)
        tree_scroll.pack(side="right", fill="y")
        self.tree.config(yscrollcommand=tree_scroll.set)

        # -----------------------------
        # Right panel: notebook tabs
        # -----------------------------
        right_frame = tk.Frame(main)
        right_frame.pack(side="left", fill="both", expand=True, padx=5, pady=5)

        self.notebook = ttk.Notebook(right_frame)
        self.notebook.pack(fill="both", expand=True)

        # Summary tab
        summary_tab = tk.Frame(self.notebook)
        self.notebook.add(summary_tab, text="Summary")

        self.summary_text = tk.Text(summary_tab, state="disabled", wrap="word")
        self.summary_text.pack(side="left", fill="both", expand=True)

        summary_scroll = tk.Scrollbar(summary_tab, command=self.summary_text.yview)
        summary_scroll.pack(side="right", fill="y")
        self.summary_text.config(yscrollcommand=summary_scroll.set)

        # Evidence tab
        evidence_tab = tk.Frame(self.notebook)
        self.notebook.add(evidence_tab, text="Evidence")

        evidence_columns = ("kind", "time", "event_type", "user", "ip", "message")
        self.evidence_tree = ttk.Treeview(
            evidence_tab,
            columns=evidence_columns,
            show="tree headings"
        )

        self.evidence_tree.heading("#0", text="Item")
        self.evidence_tree.heading("kind", text="Kind")
        self.evidence_tree.heading("time", text="Time")
        self.evidence_tree.heading("event_type", text="Event Type")
        self.evidence_tree.heading("user", text="User")
        self.evidence_tree.heading("ip", text="IP")
        self.evidence_tree.heading("message", text="Message")

        self.evidence_tree.column("#0", width=220, anchor="w")
        self.evidence_tree.column("kind", width=90, anchor="center")
        self.evidence_tree.column("time", width=165, anchor="w")
        self.evidence_tree.column("event_type", width=130, anchor="w")
        self.evidence_tree.column("user", width=100, anchor="w")
        self.evidence_tree.column("ip", width=130, anchor="w")
        self.evidence_tree.column("message", width=420, anchor="w")

        self.evidence_tree.pack(side="left", fill="both", expand=True)

        evidence_scroll_y = tk.Scrollbar(evidence_tab, command=self.evidence_tree.yview)
        evidence_scroll_y.pack(side="right", fill="y")
        self.evidence_tree.config(yscrollcommand=evidence_scroll_y.set)

        self.update_summary("Load a log file and click 'Run Analysis'.")
        self.clear_evidence()

    # -----------------------------
    # Utility methods
    # -----------------------------
    def update_summary(self, text: str) -> None:
        self.summary_text.config(state="normal")
        self.summary_text.delete("1.0", tk.END)
        self.summary_text.insert(tk.END, text)
        self.summary_text.config(state="disabled")

    def clear_evidence(self) -> None:
        for item in self.evidence_tree.get_children():
            self.evidence_tree.delete(item)

    def get_severity_color(self, severity: int) -> str:
        if severity >= 7:
            return "#ffb3b3"
        if severity >= 5:
            return "#fff0b3"
        return "white"

    def get_incident_count(self, incident: Incident) -> int:
        return sum(alert.count for alert in incident.alerts)

    def get_primary_alert_type(self, incident: Incident) -> str:
        type_counts = {}
        for alert in incident.alerts:
            type_counts[alert.alert_type] = type_counts.get(alert.alert_type, 0) + alert.count
        return max(type_counts, key=type_counts.get) if type_counts else "unknown"

    def _format_event_line(self, e: LogEvent) -> tuple[str, str, str, str, str]:
        ts = e.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        event_type = e.event_type
        user = e.username or ""
        ip = e.src_ip or ""
        msg = e.message.replace("\n", " ")
        if len(msg) > 180:
            msg = msg[:177] + "..."
        return ts, event_type, user, ip, msg

    # -----------------------------
    # Serialization helpers
    # -----------------------------
    def _event_to_dict(self, e: LogEvent) -> dict:
        return {
            "timestamp": e.timestamp.isoformat(),
            "host": e.host,
            "service": e.service,
            "pid": e.pid,
            "message": e.message,
            "event_type": e.event_type,
            "username": e.username,
            "src_ip": e.src_ip,
            "meta": e.meta,
        }

    def _alert_to_dict(self, a: Alert) -> dict:
        return {
            "alert_type": a.alert_type,
            "severity": a.severity,
            "start_time": a.start_time.isoformat(),
            "end_time": a.end_time.isoformat(),
            "src_ip": a.src_ip,
            "username": a.username,
            "count": a.count,
            "explanation": a.explanation,
            "evidence_count": len(a.evidence),
            "evidence": [self._event_to_dict(e) for e in a.evidence],
        }

    def _incident_to_dict(self, inc: Incident) -> dict:
        return {
            "incident_type": inc.incident_type,
            "severity": inc.severity,
            "start_time": inc.start_time.isoformat(),
            "end_time": inc.end_time.isoformat(),
            "key": inc.key,
            "summary": inc.summary,
            "score": inc.score,
            "rule_score": inc.rule_score,
            "ai_score": inc.ai_score,
            "ai_flagged": inc.ai_flagged,
            "count": self.get_incident_count(inc),
            "alerts": [self._alert_to_dict(a) for a in inc.alerts],
        }

    def _build_export_payload(self) -> dict:
        return {
            "exported_at": datetime.now().astimezone().isoformat(),
            "source_file": self.file_path,
            "stats": {
                "event_count": len(self.events),
                "alert_count": len(self.alerts),
                "ai_alert_count": len(self.ai_alerts),
                "incident_count": len(self.incidents),
                "ai_scored_ip_count": len(self.anomaly_results),
            },
            "incidents": [self._incident_to_dict(inc) for inc in self.incidents],
        }

    def _compute_sha256(self, file_path: str) -> str:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def _write_sha256_file(self, json_path: str) -> str:
        digest = self._compute_sha256(json_path)
        sha_path = json_path + ".sha256"
        filename = os.path.basename(json_path)

        with open(sha_path, "w", encoding="utf-8") as f:
            f.write(f"{digest}  {filename}\n")

        return sha_path

    def _read_sha256_file(self, sha_path: str) -> tuple[str, str]:
        """
        Returns (expected_digest, referenced_filename)
        Accepts lines like:
        <digest>  filename.json
        """
        with open(sha_path, "r", encoding="utf-8") as f:
            line = f.readline().strip()

        if not line:
            raise ValueError("Checksum file is empty.")

        parts = line.split(None, 1)
        if len(parts) == 1:
            return parts[0].strip(), ""
        return parts[0].strip(), parts[1].strip()

    # -----------------------------
    # File loading
    # -----------------------------
    def load_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select log file",
            filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")]
        )
        if path:
            self.file_path = path
            messagebox.showinfo("Loaded", f"Loaded: {path}")
            self.update_summary(f"Loaded file:\n{path}")
            self.clear_evidence()

    # -----------------------------
    # Populate left table
    # -----------------------------
    def populate_tree(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.tree_item_to_incident.clear()

        for inc in self.incidents:
            total_count = self.get_incident_count(inc)
            primary_type = self.get_primary_alert_type(inc)

            item_id = self.tree.insert(
                "",
                tk.END,
                values=(
                    inc.score,
                    f"{inc.ai_score:.1f}",
                    primary_type,
                    inc.key,
                    total_count,
                )
            )

            self.tree_item_to_incident[item_id] = inc

            tag = f"sev_{inc.severity}"
            self.tree.item(item_id, tags=(tag,))
            self.tree.tag_configure(tag, background=self.get_severity_color(inc.severity))

    # -----------------------------
    # Sorting
    # -----------------------------
    def sort_tree(self, column: str) -> None:
        descending = self.sort_state.get(column, False)
        self.sort_state[column] = not descending

        def key_func(inc: Incident):
            total_count = self.get_incident_count(inc)
            primary_type = self.get_primary_alert_type(inc)

            if column == "score":
                return inc.rule_score
            if column == "ai_score":
                return inc.ai_score
            if column == "type":
                return primary_type.lower()
            if column == "ip":
                return inc.key
            if column == "count":
                return total_count
            return 0

        self.incidents.sort(key=key_func, reverse=not descending)
        self.populate_tree()

    # -----------------------------
    # Run analysis
    # -----------------------------
    def run_analysis(self) -> None:
        if not self.file_path:
            messagebox.showwarning("No file", "Please load a log file first.")
            return

        try:
            self.events = load_events(self.file_path)

            rule_alerts = run_all_rules(self.events)
            self.anomaly_results = run_anomaly_detection(self.events)

            self.ai_alerts = build_ai_anomaly_alerts(
                self.events,
                self.anomaly_results,
                existing_alerts=rule_alerts,
                min_ai_score=35.0,
                max_existing_rule_severity=6,
            )

            self.alerts = list(rule_alerts) + list(self.ai_alerts)

            self.incidents = group_alerts_into_incidents(self.alerts, self.anomaly_results)

            self.incidents.sort(
                key=lambda inc: (
                    -inc.rule_score,
                    -inc.ai_score,
                    -inc.severity,
                    -self.get_incident_count(inc)
                )
            )

            self.populate_tree()

            self.update_summary(
                f"File: {self.file_path}\n"
                f"Events: {len(self.events)}\n"
                f"Rule Alerts: {len(rule_alerts)}\n"
                f"AI Alerts: {len(self.ai_alerts)}\n"
                f"AI-scored IPs: {len(self.anomaly_results)}\n"
                f"Incidents: {len(self.incidents)}"
            )
            self.clear_evidence()

        except Exception as e:
            messagebox.showerror("Error", str(e))
            self.update_summary(f"Error while analyzing file:\n{e}")
            self.clear_evidence()

    # -----------------------------
    # Export analysis
    # -----------------------------
    def export_analysis(self) -> None:
        if not self.incidents:
            messagebox.showwarning("No analysis", "Run analysis before exporting.")
            return

        path = filedialog.asksaveasfilename(
            title="Export analysis as JSON",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if not path:
            return

        try:
            payload = self._build_export_payload()

            with open(path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)

            sha_path = self._write_sha256_file(path)

            messagebox.showinfo(
                "Export complete",
                f"Saved JSON:\n{path}\n\nSaved SHA-256:\n{sha_path}"
            )

        except Exception as e:
            messagebox.showerror("Export Error", str(e))

    # -----------------------------
    # Verify export
    # -----------------------------
    def verify_export(self) -> None:
        json_path = filedialog.askopenfilename(
            title="Select exported JSON file",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if not json_path:
            return

        sha_path = json_path + ".sha256"

        if not os.path.exists(sha_path):
            messagebox.showerror(
                "Verify Error",
                f"Checksum file not found:\n{sha_path}"
            )
            return

        try:
            expected_digest, referenced_filename = self._read_sha256_file(sha_path)
            actual_digest = self._compute_sha256(json_path)

            json_filename = os.path.basename(json_path)

            if referenced_filename and referenced_filename != json_filename:
                messagebox.showwarning(
                    "Filename Mismatch",
                    f"The checksum file references:\n{referenced_filename}\n\n"
                    f"But you selected:\n{json_filename}\n\n"
                    f"Hash comparison will still be performed."
                )

            if actual_digest.lower() == expected_digest.lower():
                messagebox.showinfo(
                    "Verification Passed",
                    f"SHA-256 matches.\n\n"
                    f"File: {json_filename}\n"
                    f"Digest: {actual_digest}"
                )
            else:
                messagebox.showerror(
                    "Verification Failed",
                    f"SHA-256 does NOT match.\n\n"
                    f"File: {json_filename}\n\n"
                    f"Expected:\n{expected_digest}\n\n"
                    f"Actual:\n{actual_digest}"
                )

        except Exception as e:
            messagebox.showerror("Verify Error", str(e))

    # -----------------------------
    # Summary rendering
    # -----------------------------
    def render_summary(self, inc: Incident) -> None:
        total_count = self.get_incident_count(inc)

        text = (
            f"IP: {inc.key}\n"
            f"Type: {inc.incident_type}\n"
            f"Score: {inc.rule_score}\n"
            f"Rule Score: {inc.rule_score}\n"
            f"AI Anomaly Score: {inc.ai_score:.1f}/100\n"
            f"AI Flagged: {'yes' if inc.ai_flagged else 'no'}\n"
            f"Severity: {inc.severity}\n"
            f"Count: {total_count}\n"
            f"Time: {inc.start_time} → {inc.end_time}\n\n"
            f"{inc.summary}\n"
        )

        self.update_summary(text)

    # -----------------------------
    # Evidence rendering
    # -----------------------------
    def render_evidence(self, inc: Incident) -> None:
        self.clear_evidence()

        for alert in sorted(inc.alerts, key=lambda a: (a.severity, a.count), reverse=True):
            alert_label = f"{alert.alert_type} | sev {alert.severity} | count {alert.count}"
            alert_node = self.evidence_tree.insert(
                "",
                tk.END,
                text=alert_label,
                values=(
                    "alert",
                    "",
                    alert.alert_type,
                    alert.username or "",
                    alert.src_ip or "",
                    alert.explanation,
                ),
                open=(alert.alert_type == "ai_anomaly")
            )

            grouped: dict[str, list[LogEvent]] = defaultdict(list)
            for e in alert.evidence:
                grouped[e.event_type].append(e)

            for event_type in sorted(grouped.keys()):
                evs = sorted(grouped[event_type], key=lambda e: e.timestamp)
                group_node = self.evidence_tree.insert(
                    alert_node,
                    tk.END,
                    text=f"{event_type} ({len(evs)})",
                    values=(
                        "group",
                        "",
                        event_type,
                        "",
                        alert.src_ip or "",
                        f"{len(evs)} supporting events"
                    ),
                    open=False
                )

                MAX_EVENTS = 50
                for e in evs[:MAX_EVENTS]:
                    ts, ev_type, user, ip, msg = self._format_event_line(e)
                    self.evidence_tree.insert(
                        group_node,
                        tk.END,
                        text="event",
                        values=(
                            "event",
                            ts,
                            ev_type,
                            user,
                            ip,
                            msg
                        )
                    )

                if len(evs) > MAX_EVENTS:
                    self.evidence_tree.insert(
                        group_node,
                        tk.END,
                        text="more",
                        values=(
                            "detail",
                            "",
                            "",
                            "",
                            "",
                            f"... {len(evs) - MAX_EVENTS} more events not shown"
                        )
                    )

    # -----------------------------
    # Selection handler
    # -----------------------------
    def on_select(self, _evt) -> None:
        selected = self.tree.selection()
        if not selected:
            return

        inc = self.tree_item_to_incident[selected[0]]
        self.render_summary(inc)
        self.render_evidence(inc)


def run_gui():
    App().mainloop()