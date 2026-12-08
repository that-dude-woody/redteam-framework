"""Exfiltration Phase - Production Implementation (Expanded Toolset)."""
import logging
from core.config import FrameworkConfig
from core.knowledge_base import KnowledgeBase, Finding, session_targets_from_logs
from core.tool_executor import ToolExecutor

log = logging.getLogger(__name__)

class exfiltration:
    SENSITIVE_PATHS_LINUX = ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/root/.ssh/", "/home/"]
    SENSITIVE_PATHS_WIN   = ["C:\\Users\\", "C:\\Windows\\System32\\config\\SAM"]

    TOOLS_REGISTRY = {
        "pg_dump":      {"args": ["-U", "{db_user}", "-d", "{db_name}", "-f", "/tmp/exfil_{target}_pg.sql"]},
        "mysqldump":    {"args": ["-u", "{db_user}", "-p{db_pass}", "--all-databases", "--result-file=/tmp/exfil_{target}_mysql.sql"]},
        "mongodump":    {"args": ["--out", "/tmp/mongo_dump_{target}"]},
        "rsync":        {},
        "curl":         {},
        "7z":           {},
    }

    def __init__(self, config: FrameworkConfig, kb: KnowledgeBase, cred_store, prior_findings, prior_exploit_logs):
        self.config = config; self.kb = kb; self.cred_store = cred_store
        self.prior_findings = prior_findings; self.prior_exploit_logs = prior_exploit_logs
        self.te = ToolExecutor(default_timeout=300)

    def build_task_list(self) -> list[dict]:
        # Only targets with *established session* evidence qualify. Without a
        # session/agent channel this phase has nothing legitimate to act on.
        sessions = session_targets_from_logs(self.prior_exploit_logs)
        findings_targets = {f.target for f in self.prior_findings
                            if f.category in ("credentials", "access_granted", "credential_compromise")}
        eligible = sessions & findings_targets
        non_session = findings_targets - sessions
        if non_session:
            log.warning(
                "exfiltration: %d credential/access target(s) skipped — no established "
                "remote session (framework cannot yet execute on a compromised host)",
                len(non_session),
            )
        if not eligible:
            log.info("exfiltration: no session-backed targets — phase has nothing to do")
            return []
        tasks = []
        for t in sorted(eligible):
            tasks.append({"action": "stage_sensitive_files_linux", "target": t})
            tasks.append({"action": "enum_and_dump_databases",    "target": t})
        return tasks

    def execute_task(self, task: dict):
        # HARD GATE: this phase would run tar / pg_dump / mysqldump / mongodump
        # on the *operator's* machine, silently archiving the local host's
        # /etc/shadow, /root/.ssh, etc. There is no remote execution channel
        # (session, implant, agent) in the framework yet, so staging "sensitive
        # files of target X" locally is categorically wrong. Do nothing.
        log.error(
            "exfiltration: refusing to run '%s' against %s — no remote execution "
            "channel exists; local execution would archive the OPERATOR machine. "
            "Stage data manually over an established session.",
            task.get("action"), task.get("target"),
        )

    def _stage_linux(self, task: dict):
        # Disabled — see execute_task(). The historical implementation ran
        # `tar -czf /tmp/exfil_<target>.tar.gz -C / /etc/shadow /root/.ssh ...`
        # locally on the operator box.
        log.error(
            "exfiltration: sensitive-file staging on the operator machine is disabled. "
            "Run collection manually over an established session on %s.", task.get("target"),
        )

    def _dump_dbs(self, task: dict):
        # Disabled — see execute_task(). Database dumps also only made sense
        # with a channel to the target host.
        log.error(
            "exfiltration: database dumps cannot be performed without a remote "
            "execution channel; connect to %s directly and run the dump there.",
            task.get("target"),
        )

    def get_available_tools(self) -> list[str]: return [n for n in self.TOOLS_REGISTRY if self.te.resolve_binary(n)]
