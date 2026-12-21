"""Facts behind the escalation triggers that read file contents (D-23).

``serialization`` says whether changed lines touch serialization code;
``dependencies`` lists direct dependencies a pull request adds. Both read the
head and merge-base bytes as data and fail toward escalation.
"""

from .dependencies import (
    LOCKFILES,
    declared_names,
    is_declaration_file,
    new_direct_dependencies,
    normalise,
    requirement_name,
)
from .serialization import SERIALIZATION_MODULES, is_serialization_module, serialization_touched

__all__ = [
    "LOCKFILES",
    "SERIALIZATION_MODULES",
    "declared_names",
    "is_declaration_file",
    "is_serialization_module",
    "new_direct_dependencies",
    "normalise",
    "requirement_name",
    "serialization_touched",
]
