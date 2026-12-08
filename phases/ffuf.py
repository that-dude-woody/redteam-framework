"""Directory / file fuzzing phase using ffuf — alternative to gobuster dir module."""
import logging, shutil, subprocess
from typing import List, Dict, Any
from core.config import FrameworkConfig
from core.credential_store import CredentialStore
from core.knowledge_base import KnowledgeBase, Finding
from core.wordlists import resolve

log = logging.getLogger(__name__)


class ffuf:
    """Directory/file fuzzing with ffuf (Fuzz Faster U Fool)."""

    TOOLS_REGISTRY = {"ffuf": {}}

    def __init__(self, config: FrameworkConfig, kb: KnowledgeBase, cred_store: CredentialStore, prior_findings, prior_exploit_logs):
        self.config = config; self.kb = kb
        self.cred_store = cred_store
        self.prior_findings = prior_findings; self.prior_exploit_logs = prior_exploit_logs

    # ------------------------------------------------------------------ #
    # Task list builder
    # ------------------------------------------------------------------ #

    def build_task_list(self) -> list[dict]:
        tasks = []
        if not _resolve_binary("ffuf"):
            log.info("ffuf not found — skipping ffuf phase")
            return tasks

        known_hosts: set[str] = set()
        for f in self.prior_findings:
            if f.category in ("web_app", "open_port", "service", "vhost_found"):
                known_hosts.add(f.target)

        for t in getattr(self.config.target, 'targets', []):
            known_hosts.add(t)

        # Use any discovered vhosts as fuzz targets
        for host in sorted(known_hosts):
            base_url = host
            if not base_url.startswith("http"):
                base_url = f"http://{base_url}"
            tasks.append({"action": "dir_fuzz", "url": base_url})

        return tasks

    def execute_task(self, task: dict):
        if task["action"] == "dir_fuzz":
            self._run_dir_fuzz(task)

    # ------------------------------------------------------------------ #
    # dir-fuzz logic
    # ------------------------------------------------------------------ #

    def _run_dir_fuzz(self, task: dict):
        url = task["url"]
        wordlist = resolve("web")

        cmd = [
            "ffuf", "-u", f"{url}/FUZZ",
            "-w", wordlist,
            "-mc", "200,201,202,204,301,302,307,401,403",
            "-of", "json",   # machine-readable output; -c color codes corrupt parsing
        ]

        # _run() returns a raw CompletedProcess — only .returncode exists,
        # .success would raise AttributeError.
        res = self._run(cmd)
        if res.returncode != 0:
            return

        results = self._parse_json_results(res.stdout)
        if results is None:  # fall back to legacy text format (e.g. older ffuf)
            self._parse_text_results(res.stdout, url)
            return
        for entry in results:
            fuzzed_url = entry.get("url", "")
            status_code = int(entry.get("status") or 0)
            if not fuzzed_url or not status_code:
                continue
            self._record_hit(fuzzed_url, status_code, task)

    @staticmethod
    def _parse_json_results(text: str):
        """Parse ffuf `-of json` output. Returns a list or None if not valid JSON."""
        import json as _json
        try:
            data = _json.loads(text)
        except (_json.JSONDecodeError, ValueError):
            return None
        if isinstance(data, dict):
            return data.get("results", [])
        return data if isinstance(data, list) else None

    def _parse_text_results(self, stdout: str, url: str):
        """Legacy line-format parser (kept for old ffuf versions)."""
        for line in stdout.strip().splitlines():
            # ffuf outputs lines like:
            #   [200]    123     4567    12345.6    http://target/FUZZVAL
            parts = line.split()
            if len(parts) < 5 or not parts[0].startswith("["):
                continue
            try:
                status_code = int(parts[0].strip("[]"))
            except ValueError:
                continue

            # URL is always last field in ffuf output
            fuzzed_url = parts[-1] if len(parts) >= 2 else url
            self._record_hit(fuzzed_url, status_code,
                             {"url": url, "action": "dir_fuzz"})

    def _record_hit(self, fuzzed_url: str, status_code: int, task: dict):
        """Persist one fuzz hit. 401/403 are auth-walls (probe-worthy), not 'high'."""
        url = task.get("url") or task.get("action_target", "")
        severity = "low" if status_code in (200, 201, 202, 204, 301, 302, 307) else "medium" if status_code in (401, 403) else "info"
        self.kb.add_finding(
            Finding(phase="dir_fuzz", target=url.split("://")[-1].split("/")[0] if "://" in url else url,
                    category="directory_discovery", severity=severity,
                    title=f"[ffuf] {fuzzed_url}",
                    description=f"Status {status_code} on {fuzzed_url}",
                    metadata={"source": "ffuf", "status_code": status_code, "url": fuzzed_url}),
        )

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _run(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except (FileNotFoundError, OSError):
            return subprocess.CompletedProcess(args=cmd, returncode=127, stdout="", stderr="binary not found")

    def get_available_tools(self) -> list[str]:
        return [n for n in self.TOOLS_REGISTRY if _resolve_binary(n)]


def _resolve_binary(name: str) -> bool:
    return shutil.which(name) is not None


def _resolve_wordlist() -> str:
    # Backwards-compat shim — core.wordlists.resolve is the canonical source.
    return resolve("web")
