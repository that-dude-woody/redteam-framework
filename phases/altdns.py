"""Domain mutation / alternative DNS enumeration using altdns / dnsgen."""
import logging, os, shutil, subprocess, tempfile
from typing import List, Dict, Any
from core.config import FrameworkConfig
from core.credential_store import CredentialStore
from core.knowledge_base import KnowledgeBase, Finding
from phases.recon import _resolve_resolvers  # single resolver-location source

log = logging.getLogger(__name__)


class altdns:
    """Mutate discovered hostnames to find alternative subdomains via DNS resolution."""

    TOOLS_REGISTRY = {
        "altdns": {},
        "dnsgen": {},
    }

    def __init__(self, config: FrameworkConfig, kb: KnowledgeBase, cred_store: CredentialStore, prior_findings, prior_exploit_logs):
        self.config = config; self.kb = kb
        self.cred_store = cred_store
        self.prior_findings = prior_findings; self.prior_exploit_logs = prior_exploit_logs

    # ------------------------------------------------------------------ #
    # Task list builder
    # ------------------------------------------------------------------ #

    def build_task_list(self) -> list[dict]:
        tasks = []
        if not (_resolve_binary("altdns") or _resolve_binary("dnsgen")):
            log.info("Neither altdns nor dnsgen found — skipping domain mutation phase")
            return tasks

        # Gather base domains from recon findings
        base_domains: set[str] = set()
        for f in self.prior_findings:
            if f.category == "subdomain":
                domain = f.target
                # Extract base domain (last 2 parts)
                parts = domain.split(".")
                if len(parts) >= 2:
                    base_domains.add(".".join(parts[-2:]))

        for d in sorted(base_domains):
            tasks.append({"action": "mutate", "domain": d})

        return tasks

    def execute_task(self, task: dict):
        if task["action"] == "mutate":
            self._run_mutate(task)

    # ------------------------------------------------------------------ #
    # Mutation logic
    # ------------------------------------------------------------------ #

    def _run_mutate(self, task: dict):
        domain = task["domain"]

        # altdns mode: generate permutations, pipe to massdns for validation.
        # Per-task temp files under tempfile.mkdtemp() — parallel tasks must
        # never share input/output paths or they corrupt each other's results.
        temp_dir = tempfile.mkdtemp(prefix=f"altdns_{domain.replace('.', '_')}_")
        try:
            mutations = set()

            if _resolve_binary("dnsgen"):
                src = os.path.join(temp_dir, "dnsgen_input.txt")
                with open(src, "w") as fh:
                    fh.write(domain + "\n")
                res_gen = self._run(["bash", "-c", f"cat '{src}' | dnsgen -"])
                if res_gen.returncode == 0:
                    for line in res_gen.stdout.splitlines():
                        line = line.strip().strip(".")
                        if line:
                            mutations.add(line)

            if not mutations and _resolve_binary("altdns"):
                # altdns interface: -i <input list> -o <output list> [-w <wordlist>]
                src = os.path.join(temp_dir, "altdns_input.txt")
                out = os.path.join(temp_dir, "altdns_output.txt")
                with open(src, "w") as fh:
                    fh.write(domain + "\n")
                res_alt = self._run(["altdns", "-i", src, "-o", out])
                if res_alt.returncode == 0:
                    try:
                        with open(out) as fh:
                            for line in fh:
                                line = line.strip().strip(".")
                                if line:
                                    mutations.add(line)
                    except FileNotFoundError:
                        pass

            if not mutations:
                log.info("No mutations generated for %s (is altdns/dnsgen installed?)", domain)
                return

            # Validate mutations with massdns
            if not _resolve_binary("massdns"):
                log.info("massdns not found — recording %d unvalidated mutations for %s", len(mutations), domain)
                self._record_mutations(sorted(mutations)[:200], domain, validated=False)
                return

            input_file = os.path.join(temp_dir, "massdns_input.txt")
            output_file = os.path.join(temp_dir, "massdns_output.txt")
            with open(input_file, "w") as fh:
                fh.write("\n".join(mutations))

            res_dns = self._run([
                "massdns", "-r", _resolve_resolvers(),
                "-t", "A", "-o", "S", "--flush", input_file, output_file,
            ])
            if res_dns.returncode != 0:
                log.info("massdns validation failed for %s", domain)
                return
            try:
                with open(output_file) as fh:
                    for line in fh:
                        parts = line.split()
                        if len(parts) >= 5 and parts[3] == "A":
                            validated_domain = parts[0].strip(".")
                            self.kb.add_finding(
                                Finding(phase="altdns", target=domain, category="subdomain",
                                        severity="info", title=f"[altdns] Mutated subdomain: {validated_domain}",
                                        metadata={"source": "altdns", "base_domain": domain}),
                            )
            except FileNotFoundError:
                pass
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def _record_mutations(self, mutations: list, domain: str, validated: bool):
        """Store mutation results when no massdns validation layer is available."""
        for m in mutations:
            self.kb.add_finding(
                Finding(phase="altdns", target=domain, category="subdomain",
                        severity="info", title=f"[altdns] Mutation candidate: {m}",
                        metadata={"source": "altdns", "base_domain": domain, "validated": validated}),
            )

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _run(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except (FileNotFoundError, OSError):
            return subprocess.CompletedProcess(args=cmd, returncode=127, stdout="", stderr="binary not found")

    def get_available_tools(self) -> list[str]:
        return [n for n in self.TOOLS_REGISTRY if _resolve_binary(n)]


def _resolve_binary(name: str) -> bool:
    return shutil.which(name) is not None
