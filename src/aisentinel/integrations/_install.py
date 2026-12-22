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


"""How the generated pipelines install AISentinel."""

from aisentinel import __version__

# AISentinel is not on PyPI. An archive works in images without git.
INSTALL_TARGET = (
    f"https://github.com/PDasilva22/aisentinel/archive/refs/tags/v{__version__}.tar.gz"
)
INSTALL_COMMAND = f"pip install {INSTALL_TARGET}"
