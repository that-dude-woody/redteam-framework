"""
Advanced Report generation from the Knowledge Base.

Produces JSON and Markdown reports summarizing all findings, exploit logs,
and phase completion status for a given campaign. Includes executive summaries,
severity badges, and structured tables.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List

from core.config import FrameworkConfig, REPORTS_DIR
from core.knowledge_base import KnowledgeBase, Finding, ExploitLog


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%SZ")


def _format_creds(metadata: dict) -> str:
    """Render captured credentials from exploit-log metadata for documentation."""
    if not isinstance(metadata, dict):
        return ""
    user = metadata.get("username")
    pw = metadata.get("password")
    if user and pw:
        return f"{user}:{pw}"
    if user:
        return str(user)
    return ""


class Reporter:
    """Generate campaign reports backed by the KB."""

    def __init__(self, config: FrameworkConfig, kb: KnowledgeBase):
        self.config = config
        self.kb = kb
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    # Main entry point
    # ------------------------------------------------------------------ #

    def generate(self, formats: Optional[List[str]] = None, findings=None, logs=None):
        """Generate reports in the requested formats (json/markdown).

        By default the KB is filtered to the operator scope — the shared KB is
        campaign-agnostic, so a report must not surface prior campaigns'
        targets. Callers that also enforce a run-time window (the Engine)
        may pass pre-filtered findings/logs to override.
        """
        fmts = formats or self.config.report_format
        if findings is None:
            findings = self.get_scoped_findings()
        if logs is None:
            logs = self.get_scoped_logs()
        # Recompute the summary over exactly what is being reported — the KB
        # is campaign-agnostic, so raw summary() numbers would leak counts
        # from outside the report's scope.
        summary = self._summarize(findings, logs)

        if "json" in fmts:
            self._write_json(summary, findings, logs)

        if "markdown" in fmts:
            self._write_markdown(summary, findings, logs)

        return {f: True for f in fmts}

    def _in_scope(self, target: str) -> bool:
        from core.scope import get_run_scope, target_in_scope
        if not hasattr(self, "_cached_scope"):
            self._cached_scope = get_run_scope(self.config)
        return target_in_scope(target, self._cached_scope)

    def get_scoped_findings(self) -> list:
        """KB findings filtered to the operator scope."""
        return [f for f in self.kb.get_all_findings() if self._in_scope(f.target)]

    def get_scoped_logs(self) -> list:
        """Exploit logs filtered to the operator scope."""
        return [l for l in self.kb.get_exploit_logs() if self._in_scope(l.target)]

    def _summarize(self, findings, logs) -> dict:
        """Summary counted over the reported list only (keeps report display consistent)."""
        by_phase: dict = {}
        by_severity: dict = {}
        for f in findings:
            by_phase[f.phase] = by_phase.get(f.phase, 0) + 1
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        return {
            "total_findings": len(findings),
            "total_exploit_logs": len(logs),
            "findings_by_phase": by_phase,
            "findings_by_severity": by_severity,
            # Phase completion stamps are framework-wide bookkeeping, not
            # per-target data — keep them from the KB as before.
            "completed_phases": self.kb.summary().get("completed_phases", {}),
        }

    @property
    def _report_name(self) -> str:
        """Build a unique report filename from campaign + targets + timestamp."""
        ts = _timestamp().replace("Z", "")
        target_slug = "_".join(
            t.strip().replace(".", "_").replace("/", "_").replace(":", "_")[:20]
            for t in getattr(self.config.target, 'targets', ['unknown'])[:3]
        )
        return f"{self.config.campaign_id}_{target_slug}_{ts}"

    # ------------------------------------------------------------------ #
    # JSON report
    # ------------------------------------------------------------------ #

    def _write_json(self, summary, findings, logs):
        payload = {
            "campaign_id": self.config.campaign_id,
            "operator": self.config.operator_name,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": summary,
            "findings": [f.__dict__ for f in findings],
            "exploit_logs": [l.__dict__ for l in logs],
        }

        path = REPORTS_DIR / f"{self._report_name}.json"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        return path

    # ------------------------------------------------------------------ #
    # Markdown report (Advanced)
    # ------------------------------------------------------------------ #

    def _write_markdown(self, summary, findings, logs):
        lines = []
        
        # --- Header & Executive Summary ---
        lines.append(f"# 🔴 Red Team Campaign Report: {self.config.campaign_id}")
        lines.append(f"**Operator:** {self.config.operator_name}  \n**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append("")
        
        # Executive Summary Section
        total_findings = summary.get('total_findings', 0)
        critical = summary.get('findings_by_severity', {}).get('critical', 0)
        high = summary.get('findings_by_severity', {}).get('high', 0)
        medium = summary.get('findings_by_severity', {}).get('medium', 0)
        
        lines.append("## 📊 Executive Summary")
        lines.append(f"- **Total Findings:** {total_findings}")
        lines.append(f"- **Critical Risk Findings:** 🔴 {critical}")
        lines.append(f"- **High Risk Findings:** 🟠 {high}")
        lines.append(f"- **Medium/Low Findings:** 🟡 {medium + summary.get('findings_by_severity', {}).get('low', 0)}")
        
        # Phase Completion Status
        done = summary.get("completed_phases", {})
        if done:
            lines.append("\n### ✅ Completed Phases:")
            for phase, ts in sorted(done.items()):
                lines.append(f"   - `{phase}` @ {ts}")
        lines.append("")

        # --- Detailed Findings (Structured Table) ---
        lines.append("## 🔍 Detailed Findings")
        if findings:
            lines.append("| Severity | Title | Target | CVSS | CWE | MITRE TTP |")
            lines.append("|---|---|---|---|---|---|")
            
            # Sort by severity: critical > high > medium > info
            sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
            sorted_findings = sorted(findings, key=lambda f: sev_order.get(f.severity, 5))
            
            for f in sorted_findings:
                # Severity Badge
                badge_map = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🔵', 'info': '⚪'}
                sev_icon = badge_map.get(f.severity, '⚫')
                
                # Sanitize evidence for table cells (remove newlines)
                evid_short = f.evidence.replace('\n', ' ')[:50] + ("..." if len(str(f.evidence)) > 50 else "")
                
                lines.append(
                    f"| {sev_icon} **{f.severity.upper()}** | {f.title} | `{f.target}` | "
                    f"{f.metadata.get('cvss', 'N/A') or ''} | {f.metadata.get('cwe', 'N/A') or ''} | "
                    f"{f.metadata.get('mitre_ttp', 'N/A') or ''} |"
                )
            lines.append("")

        # --- Exploit Logs ---
        if logs:
            lines.append("## 💥 Exploitation Log")
            lines.append("| Time (UTC) | Status | Technique | Target | Access Level | Tool/Method | Credentials |")
            lines.append("|---|---|---|---|---|---|---|")
            for l in logs:
                icon = "✅" if l.status == "success" else "❌"
                ts = (l.timestamp or "").replace("T", " ").split("+")[0][:19]
                cred = _format_creds(l.metadata)
                technique = l.technique or "N/A"
                lines.append(
                    f"| {ts or 'N/A'} | {icon} | `{technique}` | `{l.target}` | {l.access_level or 'N/A'} | "
                    f"`{l.tool}` | `{cred}` |"
                )
            lines.append("")

            # --- Full exploit-log documentation (command, metadata, timestamps) ---
            lines.append("### 🗂️ Exploit Log Details")
            for l in logs:
                ts = (l.timestamp or "").replace("T", " ").split("+")[0][:19]
                lines.append(f"#### {l.technique or 'N/A'} → `{l.target}` ({l.status}) @ {ts or 'timestamp unavailable'} UTC")
                lines.append(f"- **Tool:** `{l.tool}`")
                lines.append(f"- **Access level:** {l.access_level or 'N/A'}")
                lines.append(f"- **Command:** `{l.command or 'N/A'}`")
                if l.metadata:
                    lines.append(f"- **Metadata:** `{json.dumps(l.metadata, default=str)}`")
                lines.append("")


        # --- Appendix (Raw Evidence for key findings) ---
        if findings:
            lines.append("## 📎 Raw Evidence Highlights")
            for f in sorted_findings[:5]:  # Top 5 most critical findings first
                lines.append(f"### [{f.severity.upper()}] {f.title} ({f.target})")
                if f.description:
                    lines.append(f"**Description:**\n{f.description}")
                if f.evidence:
                    lines.append(f"**Evidence:**\n```text\n{f.evidence[:500]}\n```")
                lines.append("")

        path = REPORTS_DIR / f"{self._report_name}.md"
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        return path

    # ------------------------------------------------------------------ #
    # MITRE ATT&CK export
    # ------------------------------------------------------------------ #

    def generate_mitre(self, findings=None, logs=None) -> Path:
        """Export findings mapped to MITRE ATT&CK techniques.

        Maps each finding category / exploit log technique to a known
        ATT&CK ID (Txxxx).  Output is a JSONL file — one JSON object
        per row — suitable for downstream ingestion into C2 dashboards
        or custom pivot tables. Defaults to the operator-scoped KB state
        (same rule as ``generate``); callers may pass pre-filtered lists.
        """
        findings = self.get_scoped_findings() if findings is None else findings
        logs = self.get_scoped_logs() if logs is None else logs
        # ── static mappings ────────────────────────────────────────
        CATEGORY_TO_MITRE = {
            "vulnerability":     ("T1190", "Exploit Public-Facing Application"),
            "credential_compromise": ("T1110", "Brute Force"),
            "pivot":             ("T1021", "Remote Services"),
            "remote_shell":      ("T1059", "Command and Scripting Interpreter"),
            "credential_dump":   ("T1003", "OS Credential Dumping"),
            "privesc_vector":    ("T1068", "Exploitation for Privilege Escalation"),
            "access_granted":    ("T1078", "Valid Accounts"),
            "exploit_db_match":  ("T1587", "Develop Capabilities"),
        }

        TECHNIQUE_TO_MITRE = {
            "SSH_Pivot":     ("T1021.004", "SSH"),
            "WinRM_Pivot":   ("T1021.007", "Windows Remote Management"),
            "BruteForce_SSH":    ("T1110.001", "Online Guessing"),
            "BruteForce_FTP":    ("T1110.004", "Password Spraying"),
            "BruteForce_SMTP":   ("T1110.003", "Credential Stuffing"),
        }

        findings = self.kb.get_all_findings()
        logs = self.kb.get_exploit_logs()

        rows: list[dict] = []

        for f in findings:
            mitre_id, mitre_name = CATEGORY_TO_MITRE.get(
                f.category, (f.metadata.get("mitre_ttp", "T1001"), "Unknown")
            )
            rows.append({
                "tactic": "Impact",
                "technique_id": mitre_id,
                "technique_name": mitre_name,
                "source_category": f.category,
                "target": f.target,
                "severity": f.severity,
                "title": f.title,
                "phase": f.phase,
            })

        for l in logs:
            mitre_id, mitre_name = TECHNIQUE_TO_MITRE.get(
                l.technique, (l.metadata.get("mitre_ttp", "T1001"), "Unknown")
            )
            rows.append({
                "tactic": "Execution" if "BruteForce" in l.technique else "Lateral Movement",
                "technique_id": mitre_id,
                "technique_name": mitre_name,
                "target": l.target,
                "tool": l.tool,
                "status": l.status,
            })

        path = REPORTS_DIR / f"{self._report_name}_mitre.jsonl"
        with open(path, "w", encoding="utf-8") as fh:
            for row in rows:
                json.dump(row, fh)
                fh.write("\n")

        return path
