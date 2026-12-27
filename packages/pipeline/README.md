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

C2 confirms a small set of forms that are known to be safe and refuses everything else. A form it refuses wrongly stays open for a person.

## Known gaps

**C2 reads the file of the finding and no other.** So it does not see:

- a wrapper in another module whose `execute` formats its values into the statement instead of binding them;
- code in another module that changes a local variable or a library this file uses;
- a value that another module marked as SQL.

**The check of a patch looks at the reported call.** Another call the patch adds is refused when its name starts with `execute`, or when it is given a string built with `%`, `+`, `.format` or an f-string. A value handed over in any other form, such as `callproc(name, ...)`, `.replace`, `.join` or a string built in steps, is not refused.

Each of these gaps has a test that is expected to fail (`tests/reasons`, `tests/patch_acceptance`). The sentence shown with a dismissal names the first gap as well.

## What the secret scan reads

Gitleaks passes over a file whose name holds the suffix of an archive, or whose first bytes look like a program. Such a file is handed to it under another name and with an empty line in front, so that it is read; a finding names the real path and line. A real archive, told by its content, is not read: a changed one is the blocking finding `unscannable_content` with the rule `archive`.

Known limits:

- What Gitleaks' own allowlist of paths hides, such as `node_modules/` or a `.png`, is not read. The ledger says so.
- Brotli and zlib leave no mark in the content. A file compressed that way under a harmless name counts as scanned.
- An exact file name in the allowlist of the default branch's `.gitleaks.toml` does not fit the other name. An entry for its directory does, and so does `.gitleaksignore`.

## What a model sees of a removal

The input shows the lines a changed file lost, and names files that were deleted, emptied or moved off the production surface. Removed text is held back when the old version of the file holds a secret or was not scanned for one, when a line has more than 1,000 characters, and where it looks like a secret. The input then says how many lines are missing, and the summary names the file.

A character that YAML, JavaScript or another language takes for a line end, such as a lone carriage return, is shown as `␤`, since code can follow it after a comment.

Known limits:

- A guard that the change keeps in a function nobody calls counts as moved, not as removed. No line is marked, and only the code itself shows it.
- A secret handed over as a plain argument, `login("a", "b")`, is not recognised by its shape. Only the secret scan can find it.
- When a change leaves no line of the head to show, for example because it only deletes files, no model is asked and the run counts as analysis not obtained.
