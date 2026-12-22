"""CrossGuard preflight checks: what is missing here, and what to type to fix it.

Standard library only, so every service can depend on it. ``core`` has the types and the runner,
``probes`` the calls that ask the machine, ``parts`` and ``machine`` the checks several roles
share, ``host`` the checks of a developer's machine. The checks of a service live in that
service's package.
"""
