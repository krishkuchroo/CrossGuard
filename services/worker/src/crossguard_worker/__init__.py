"""CrossGuard Temporal driver: workflow and activities over the pipeline's stage functions.

Messages between the workflow and its activities carry run ids and content digests only; the
values themselves live in a content store (``refs``).
"""
