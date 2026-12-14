class Conflict(Exception):
    """A guarded mutation could not be applied to the current version."""


class Missing(Exception):
    """The named resource was not found."""


class DependencyError(Exception):
    """A required dependency is unavailable; do not claim success."""
