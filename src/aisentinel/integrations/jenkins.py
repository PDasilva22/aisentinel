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


JENKINS_TEMPLATE = """
// AISentinel — Jenkins Pipeline
// Add to your Jenkinsfile

pipeline {
    agent {
        docker { image 'python:3.11-slim' }
    }
    environment {
        AISENTINEL_CONFIG = 'aisentinel.yaml'
    }
    stages {
        stage('AISentinel Scan') {
            steps {
                sh 'pip install aisentinel'
                sh 'aisentinel scan --target . --format sarif --output aisentinel-results.sarif || true'
                sh 'aisentinel scan --target . --format json --output aisentinel-results.json'
                script {
                    def json = readJSON file: 'aisentinel-results.json'
                    def critical = json.summary?.critical ?: 0
                    def high = json.summary?.high ?: 0
                    if (critical + high > 0) {
                        error "AISentinel: ${critical} critical, ${high} high findings"
                    }
                    echo "AISentinel scan passed"
                }
            }
            post {
                always {
                    archiveArtifacts artifacts: 'aisentinel-results.*', allowEmptyArchive: true
                }
            }
        }
    }
}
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
        return "Jenkins: Add Jenkinsfile.aisentinel. Includes SARIF + artifact archiving + auto-fail on critical/high."
