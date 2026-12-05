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


"""GitLab CI/CD integration — .gitlab-ci.yml template generation."""
from __future__ import annotations

from pathlib import Path


GITLAB_CI_TEMPLATE = """
# AISentinel — GitLab CI Security Scan
# Add to your .gitlab-ci.yml

aisentinel-scan:
  stage: test
  image: python:3.11-slim
  variables:
    AISENTINEL_CONFIG: "aisentinel.yaml"
  before_script:
    - pip install aisentinel
    - aisentinel rules --list > /dev/null
  script:
    - aisentinel scan --target . --format sarif --output aisentinel-results.sarif
    - aisentinel scan --target . --format json --output aisentinel-results.json
    - |
      VIOLATIONS=$(cat aisentinel-results.json | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('summary',{}).get('critical',0) + d.get('summary',{}).get('high',0))")
      if [ "$VIOLATIONS" -gt 0 ]; then
        echo "AISentinel found $VIOLATIONS critical/high violations"
        exit 1
      fi
    - echo "AISentinel scan passed"
  artifacts:
    paths:
      - aisentinel-results.sarif
      - aisentinel-results.json
    reports:
      sast: aisentinel-results.json
    when: always
  allow_failure: false
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
"""


class GitLabCIIntegration:
    """Generate GitLab CI templates for AISentinel."""

    @staticmethod
    def generate_config() -> str:
        return GITLAB_CI_TEMPLATE

    @staticmethod
    def save_to_project(project_dir: Path | str) -> Path:
        project_dir = Path(project_dir)
        gitlab_ci_path = project_dir / ".gitlab-ci.yml"
        if gitlab_ci_path.exists():
            existing = gitlab_ci_path.read_text()
            if "aisentinel-scan" not in existing:
                gitlab_ci_path.write_text(existing + "\n\n" + GITLAB_CI_TEMPLATE)
        else:
            gitlab_ci_path.write_text(GITLAB_CI_TEMPLATE)
        return gitlab_ci_path

    @staticmethod
    def get_docs() -> str:
        return "GitLab CI: Copy .gitlab-ci.yml template. Scans run on MRs and default branch. SARIF output for Security Dashboard."
