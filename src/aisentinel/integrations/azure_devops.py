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


"""Azure DevOps pipeline integration — azure-pipelines.yml template."""
from __future__ import annotations

from pathlib import Path


AZURE_PIPELINE_TEMPLATE = """
# AISentinel — Azure DevOps Pipeline
# Add to your azure-pipelines.yml

trigger:
  branches:
    include:
      - main
      - develop

pool:
  vmImage: 'ubuntu-latest'

steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: '3.11'

  - script: |
      pip install aisentinel
      aisentinel scan --target . --format sarif --output $(Build.ArtifactStagingDirectory)/aisentinel-results.sarif
      aisentinel scan --target . --format json --output $(Build.ArtifactStagingDirectory)/aisentinel-results.json
    displayName: 'AISentinel Security Scan'

  - task: PublishBuildArtifacts@1
    inputs:
      pathToPublish: '$(Build.ArtifactStagingDirectory)'
      artifactName: 'security-reports'
    condition: always()
"""


class AzureDevOpsIntegration:
    """Generate Azure DevOps pipeline templates for AISentinel."""

    @staticmethod
    def generate_config() -> str:
        return AZURE_PIPELINE_TEMPLATE

    @staticmethod
    def save_to_project(project_dir: Path | str) -> Path:
        project_dir = Path(project_dir)
        azure_path = project_dir / "azure-pipelines.aisentinel.yml"
        azure_path.write_text(AZURE_PIPELINE_TEMPLATE)
        return azure_path

    @staticmethod
    def get_docs() -> str:
        return "Azure DevOps: Add azure-pipelines.aisentinel.yml. SARIF output for Security tab + artifact publishing."
