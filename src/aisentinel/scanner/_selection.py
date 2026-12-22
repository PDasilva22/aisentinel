# This file is part of AISentinel.
#
# AISentinel is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# AISentinel is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with AISentinel. If not, see <https://www.gnu.org/licenses/>.
#


"""Which findings to report: comments that silence them, and changed files."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aisentinel.scanner import Finding

# "# aisentinel: ignore" or "// aisentinel: ignore[AISEC-011, AISEC-013]"
_IGNORE = re.compile(
    r"(?:#|//|<!--)\s*aisentinel:\s*ignore(?:\[(?P<ids>[^\]]*)\])?", re.IGNORECASE
)


def drop_suppressed(root: Path, findings: list[Finding]) -> tuple[list[Finding], int]:
    """Remove findings with an ignore comment on their line or the one above."""
    kept = []
    cache: dict[str, list[str]] = {}
    for finding in findings:
        if finding.location is None or finding.line is None:
            kept.append(finding)
            continue
        if finding.location not in cache:
            path = root if root.is_file() else root / finding.location
            text = path.read_text(encoding="utf-8", errors="ignore")
            cache[finding.location] = text.split("\n")
        if not _is_ignored(cache[finding.location], finding):
            kept.append(finding)
    return kept, len(findings) - len(kept)


def _is_ignored(lines: list[str], finding: Finding) -> bool:
    assert finding.line is not None
    candidates = [lines[finding.line - 1]]
    if finding.line > 1:
        above = lines[finding.line - 2].strip()
        if above.startswith(("#", "//", "<!--")):  # a comment on its own line
            candidates.append(above)
    for text in candidates:
        match = _IGNORE.search(text)
        if match and (
            match["ids"] is None
            or finding.rule_id in {i.strip().upper() for i in match["ids"].split(",")}
        ):
            return True
    return False


def changed_files(root: Path, revision: str) -> set[str]:
    """Files below `root` that differ from `revision`, new ones included."""
    folder = root if root.is_dir() else root.parent
    if revision.startswith("-"):
        raise ValueError(f"Invalid git revision: {revision}")

    def git(*arguments: str) -> set[str]:
        try:
            output = subprocess.run(
                ["git", *arguments],
                cwd=folder,
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        except FileNotFoundError:
            raise ValueError("--diff needs git") from None
        except subprocess.CalledProcessError as exc:
            detail = exc.stderr.strip().split("\n")[0]
            raise ValueError(f"--diff {revision}: {detail}") from None
        return {name for name in output.split("\0") if name}

    # --relative also leaves out what is not below the folder.
    changed = git("diff", "--name-only", "--relative", "-z", revision, "--")
    return changed | git("ls-files", "--others", "--exclude-standard", "-z")
