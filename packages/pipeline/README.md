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

Each has a test that is expected to fail (`tests/reasons`, `tests/patch_acceptance`). The sentence shown with a dismissal names the first gap as well.
