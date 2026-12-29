# crossguard-pipeline

The steps of the merge gate: scan, checks against the manifest, triage, the model stage, corroboration, patches and the gate itself. `stages` holds one function for each step; `run_review` runs them in order.

## What a dismissal rests on

A model may call a finding of a scanner a false positive. Code then checks the claim, and the gate's table decides.

| Check | What it asks |
|---|---|
| C1 | Is the place, the quote and the name the model cites really there? |
| C2 | Does the code show the reason the model gives? |
| C3 | Do two further runs say the same? |

A high or critical finding needs all three, a medium one C1 and C2. For a low one C1 is enough, unless C2 was run and did not pass. The reason `other` dismisses nothing.

**A high finding the model calls false, which code cannot confirm, goes to a person instead of being blocked.** It needs C1, C3 with the same reason in all three answers, and a C2 that was run and failed, or the reason `other`, which has no check. A missing check, one that crashed, a critical finding and any other blocking finding still block. An approver has to act before the merge either way. Three equal answers of one model do not show that the code is safe.

A new run asks the model again, so such a finding can change between "blocked" and "needs a person". A `waive` counts for both; an `approve` does not count for a finding that blocks. The summary names every command that did not count and says what to write instead.

C2 confirms a small set of forms that are known to be safe and refuses everything else. A form it refuses wrongly stays open for a person.

## A trusted sanitizer

The reason `sanitized_by_trusted_function` is confirmed when the value at the reported call is directly the result of a function the default branch's manifest trusts, and `sanitizer_kinds` states that place for it: a function that makes a path safe does nothing for a shell. A name without an entry confirms nothing.

The pull request writes every other file, so the function has to be left alone as well. It is not confirmed when

- its module, a module it imports at any distance, or a package above it is changed, new or cannot be read;
- a link or a compiled module would be loaded in the place of one of these or of a library they use;
- a changed file does more with one of these modules than import it and call its functions, or stores into a library they use. When one of them can change what it holds, only the sanitizer itself may be called;
- they read the environment and a changed file may set it, or they read a file.

This looks at more than what a pull request is likely to do, so an honest one can end with "not confirmed" too: a test that patches the sanitizer is enough.

## Known gaps

**C2 reads the file of the finding and, for a trusted sanitizer, what is listed above.** So it does not see:

- a wrapper in another module whose `execute` formats its values into the statement instead of binding them;
- code in another module that changes a local variable or a library this file uses;
- a value that another module marked as SQL.

**The check of a patch looks at the reported call.** Another call the patch adds is refused when its name starts with `execute`, or when it is given a string built with `%`, `+`, `.format` or an f-string. A value handed over in any other form, such as `callproc(name, ...)`, `.replace`, `.join` or a string built in steps, is not refused.

**A sanitizer can be reached without naming its module in one piece**, for example through `sys.modules` with a name put together, or through an object a function is given. Nor is a setting seen that a library reads for it, or another version of a library that is not in the repository.

Each of these gaps but the two about libraries has a test that is expected to fail (`tests/reasons`, `tests/patch_acceptance`). The sentence shown with a dismissal names the first gap as well.

## What the secret scan reads

Gitleaks passes over a file whose name holds the suffix of an archive, or whose first bytes look like a program. Such a file is handed to it as a copy with another name and an empty line in front, so that it is read; a finding names the real path and line. A changed real archive, told by its content, is the blocking finding `unscannable_content` with the rule `archive`. It is read as text all the same, so a secret that can be seen in it is named as well. Above 10 MB that is done only when it looks like text.

One case goes by the name: a file that ends in `.br` and is not text counts as an archive, since brotli leaves no mark in the content.

Known limits:

- What Gitleaks' own allowlist of paths hides, such as `node_modules/` or a `.png`, is not read. The ledger says so.
- An archive that is not recognised counts as scanned, though what it holds is not read: brotli or zlib under any other name, `.lzma` with unusual settings, a gzip after a shell script, cpio, LHA, ARJ, SquashFS, a git pack, a `.dmg`. So does text in UTF-16, in which Gitleaks finds nothing.
- An entry of the default branch's `.gitleaksignore` holds for a copy. One in the allowlist of its `.gitleaks.toml` holds when it is about the directory or the last ending, and not when it is about the name: `\.spec\.ts$` does not cover `crypto.browser.spec.ts`, which can then give a finding.
- An allowlist pattern made for other files can fit a copy when it goes by the length of a name, by `\W` or by what a name must not hold.
- A rule of the default branch's own that must match at the very start of a file does not match in a copy.

## What a model sees of a removal

The input shows the lines a changed file lost, and names files that were deleted, emptied or moved off the production surface. Removed text is held back when the old version of the file holds a secret or was not scanned for one, when a line has more than 1,000 characters, when Gitleaks would have passed over the name, and where it looks like a secret. The input then says how many lines are missing, and the summary names the file.

A character that YAML, JavaScript or another language takes for a line end, such as a lone carriage return, is shown as `␤`, since code can follow it after a comment.

Known limits:

- A guard that the change keeps in a function nobody calls counts as moved, not as removed. No line is marked, and only the code itself shows it.
- A secret handed over as a plain argument, `login("a", "b")`, is not recognised by its shape. Only the secret scan can find it.
- When a change leaves no line of the head to show, for example because it only deletes files, no model is asked and the run counts as analysis not obtained.
