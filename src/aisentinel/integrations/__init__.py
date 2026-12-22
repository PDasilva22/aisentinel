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


"""CI/CD platform integrations beyond GitHub Actions."""

from .azure_devops import AzureDevOpsIntegration
from .gitlab_ci import GitLabCIIntegration
from .jenkins import JenkinsIntegration

__all__ = ["GitLabCIIntegration", "JenkinsIntegration", "AzureDevOpsIntegration"]
