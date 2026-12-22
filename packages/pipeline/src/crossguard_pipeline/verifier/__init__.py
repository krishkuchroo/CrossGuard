"""The verify stage's parts: options, the prompt, the input and the reading of an answer.

``stages.verify`` puts them together. ``options`` holds what a driver may set
and the ``Completer`` seam through which a provider is called; ``prompt``
holds the system prompt and the layout that keeps untrusted text inside
delimited blocks; ``material`` chooses what a model is shown; ``chunks``
splits it into requests of whole files; ``validate`` turns an answer into a
strict ``Verdict`` or nothing and reduces it by checks that can only discard.
"""

from .chunks import Chunk, ChunkPlan, plan_chunks
from .material import (
    AUTHOR_TEXT_MAX_BYTES,
    CONTEXT_LINES,
    Material,
    build_material,
    manifest_slice,
    merge_ranges,
    usable_path,
)
from .options import (
    DEFAULT_CALL_TIMEOUT_S,
    DEFAULT_OLLAMA_MAX_BYTES,
    DEFAULT_RUN_BUDGET_S,
    MAX_CHUNKS,
    MODEL_ID_UNREPORTED,
    Completer,
    VerifyOptions,
    single_attempt,
)
from .prompt import (
    DELIMITER_RE,
    DIGEST_DELIMITER,
    GAP_LINE,
    LABEL_BODY,
    LABEL_COMMIT,
    LABEL_FILE,
    LABEL_FINDINGS,
    LABEL_MANIFEST,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    AuthorText,
    FileLines,
    FindingEntry,
    FixedParts,
    InputParts,
    input_digest,
    json_line,
    occurs_in_data,
    render,
    rendered_bytes,
)
from .validate import Settled, needs_human_for, parse_verdict, settle, within_caps

__all__ = [
    "AUTHOR_TEXT_MAX_BYTES",
    "CONTEXT_LINES",
    "DEFAULT_CALL_TIMEOUT_S",
    "DEFAULT_OLLAMA_MAX_BYTES",
    "DEFAULT_RUN_BUDGET_S",
    "DELIMITER_RE",
    "DIGEST_DELIMITER",
    "GAP_LINE",
    "LABEL_BODY",
    "LABEL_COMMIT",
    "LABEL_FILE",
    "LABEL_FINDINGS",
    "LABEL_MANIFEST",
    "MAX_CHUNKS",
    "MODEL_ID_UNREPORTED",
    "PROMPT_VERSION",
    "SYSTEM_PROMPT",
    "AuthorText",
    "Chunk",
    "ChunkPlan",
    "Completer",
    "FileLines",
    "FindingEntry",
    "FixedParts",
    "InputParts",
    "Material",
    "Settled",
    "VerifyOptions",
    "build_material",
    "input_digest",
    "json_line",
    "manifest_slice",
    "merge_ranges",
    "needs_human_for",
    "occurs_in_data",
    "parse_verdict",
    "plan_chunks",
    "render",
    "rendered_bytes",
    "settle",
    "single_attempt",
    "usable_path",
    "within_caps",
]
