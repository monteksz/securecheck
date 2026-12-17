"""SecureCheck scanner engine: read-only Linux security auditing."""
from .engine import ScanCancelled, run_scan
from .loader import RuleLoadError, load_rules, ruleset_hash
from .models import (CATEGORIES, SEVERITY_WEIGHTS, EvidenceItem, HandlerResult, Rule, RuleResult,
                     ScanReport, ScoreSummary, Severity, Status, TargetDescription)
from .readonly import ReadOnlyViolation, allowed_binaries, assert_allowed, is_allowed_command
from .scoring import compute_summary
from .sshutil import fingerprint_sha256, probe_host_key
from .targets import (HostKeyMismatch, HostKeyUnverified, LocalTarget, SSHConnectionError, SSHAuthFailed,
                      SSHTarget)

__version__ = "0.1.0"

__all__ = [
    "CATEGORIES", "SEVERITY_WEIGHTS", "EvidenceItem", "HandlerResult", "Rule", "RuleResult", "ScanReport",
    "ScoreSummary", "Severity", "Status", "TargetDescription", "ScanCancelled", "run_scan", "load_rules",
    "ruleset_hash", "RuleLoadError", "ReadOnlyViolation", "allowed_binaries", "assert_allowed",
    "is_allowed_command", "compute_summary", "fingerprint_sha256", "probe_host_key", "HostKeyMismatch",
    "HostKeyUnverified", "LocalTarget", "SSHConnectionError", "SSHAuthFailed", "SSHTarget", "__version__",
]
