"""The CrossGuard patch sandbox.

The launcher (``crossguard_sandbox.launcher``) is the only component that holds the Docker
socket; it exposes two fixed operations, build and run, behind a bearer token. The container
side (``crossguard_sandbox.runner``) and the client that implements the pipeline's sandbox
port are added alongside it. Holding the socket is a privileged capability and a stated
trade-off, not a claim of isolation.
"""
