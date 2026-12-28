"""YARA scanner (held-out, signature-based).

Matches a PE against the pre-compiled rule bundle
``sources/detectors/yara_rules/combined_rules.yarc`` (ReversingLabs +
Neo23x0 signature-base + YaraForge), built by ``compile_rule.py``. Uses
``yara-python`` (installed in the project ``.venv/``); there is no CLI binary.
"""

from __future__ import annotations

from pathlib import Path

from .core import digest, failed, local_path, result


def parse_matches(matches) -> list[str]:
    return [getattr(match, "rule", str(match)) for match in (matches or [])]


class YaraScanner:
    def __init__(self, config):
        self.config = config["yara"]
        self._rules = None

    def _load(self):
        if self._rules is None:
            import yara  # defer: yara-python only in .venv

            path = local_path(self.config["rules"])
            if not path.is_file():
                raise FileNotFoundError(f"YARA rules not found: {path}")
            self._rules = yara.load(filepath=str(path))
        return self._rules

    def doctor(self):
        self._load()
        return {
            "rules_path": str(local_path(self.config["rules"])),
            "rules_sha256": digest(local_path(self.config["rules"])),
        }

    def scan(self, artifact):
        try:
            rules = self._load()
            matches = rules.match(artifact["path"])
            names = parse_matches(matches)
            response = result(bool(names), rule_matches=names)
            response.update(version={"rules_sha256": digest(local_path(self.config["rules"]))})
            return response
        except FileNotFoundError as error:
            return failed(str(error), "INFRA_FAILURE")
        except Exception as error:
            return failed(f"YARA scan failed: {error}", "INFRA_FAILURE")

    def close(self):
        self._rules = None
