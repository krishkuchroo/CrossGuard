"""The CrossGuard patch sandbox.

The launcher (``crossguard_sandbox.launcher``) is the only component that holds the Docker
socket; it exposes two fixed operations, build and run, behind a bearer token. The container
side is ``crossguard_sandbox.runner``; the worker side is ``crossguard_sandbox.client``, which
implements the pipeline's sandbox port over HTTP, and ``crossguard_sandbox.context``, which packs
the two trees. Only ``launcher`` and ``cli`` import the container runtime. Holding the socket is
a privileged capability and a stated trade-off, not a claim of isolation.
"""
