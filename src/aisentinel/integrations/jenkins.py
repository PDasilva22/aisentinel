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


"""Jenkins pipeline integration — Jenkinsfile template generation."""

from __future__ import annotations

from pathlib import Path

from ._install import INSTALL_COMMAND

JENKINS_TEMPLATE = f"""
// AISentinel — Jenkins Pipeline
// Add the stage to your Jenkinsfile. It fails on high or critical findings.

pipeline {{
    agent {{
        docker {{
            image 'python:3.11-slim'
            args '-u root'
        }}
    }}
    stages {{
        stage('AISentinel Scan') {{
            steps {{
                sh '{INSTALL_COMMAND}'
                sh 'aisentinel scan --target . --output sarif --output-file aisentinel-results.sarif'
            }}
            post {{
                always {{
                    archiveArtifacts artifacts: 'aisentinel-results.sarif', allowEmptyArchive: true
                }}
            }}
        }}
    }}
}}
"""


class JenkinsIntegration:
    """Generate Jenkins pipeline templates for AISentinel."""

    @staticmethod
    def generate_config() -> str:
        return JENKINS_TEMPLATE

    @staticmethod
    def save_to_project(project_dir: Path | str) -> Path:
        project_dir = Path(project_dir)
        jenkinsfile = project_dir / "Jenkinsfile.aisentinel"
        jenkinsfile.write_text(JENKINS_TEMPLATE)
        return jenkinsfile

    @staticmethod
    def get_docs() -> str:
        return "Jenkins: writes Jenkinsfile.aisentinel. It fails on high or critical findings and archives the SARIF report."
