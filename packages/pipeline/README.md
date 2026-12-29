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

## How a patch comes about

The model gives line numbers and the new lines, and code builds the unified diff from the head file. The model names no file and writes no context. It is told which lines it may change; a change elsewhere is refused by the check of the place. An answer is refused, never repaired, when it

- names a line it was not shown, a range that ends before it starts, or one line twice;
- holds a line break or a character nobody sees in a new line: a control or format character, a blank other than the space and the tab, or one that Unicode calls ignorable or that is an empty glyph by its name;
- holds, outside strings and comments, anything that is not ASCII, but for a whole name that stands in the file now and stood in it at the merge base, which the pull request cannot write;
- gives back a line as the input shows it when the line is another one, or starts a line with its number;
- has a new line of more than 199 characters, since the summary cuts a longer one;
- replaces lines that end in two different ways, changes nothing, or is too large.

A file with a carriage return inside a line is not asked about, since `git` counts its lines otherwise. Neither is a finding between lines so long that no diff fits.

A diff that code built is checked like any other: it has to pass every acceptance check and then the tests. `PatchRequests.refused_answers` counts the refused answers by reason. `PatchCounts.refused_details` names the check that refused a patch and why, and `unconfirmed_details` says why a suggestion could not be confirmed.

**A patch may not take protection away.** For a finding of every kind it is refused when the patched files break a rule of the manifest that the head does not break: a route without its dependency, a changed trust anchor, a new mark that hides a line from a scanner. After the re-check, code compares the two files statement by statement. The patch is accepted only when code can show that nothing but the reported fault changed. For a scanner's finding code knows what the repair is, so only this may differ:

- the reported call, when it is the same query with its values bound, the same command without its shell, or the same document with a safe loader;
- the call as its safe twin with the same argument: `yaml.load(x)` and `yaml.safe_load(x)`, `eval(x)` and `ast.literal_eval(x)`;
- the assignments that the call is read through;
- a new comment in plain words.

For a finding of the model's own or about a route, a new line beside the reported one can be the repair. There the list has as well:

- a new name in a function, bound to a value made of listed calls that are handed no function;
- a new check that ends in an exception or an error answer with fixed words, and that takes in no statement that was there;
- a dependency the project has, added to a route.

On the reported line of a finding of the model's own there is no free new value either, since the call that goes may be the check. It may bind the values of its query. Beyond that there are two fixed pairs (`patch_acceptance/pairs.py`): a request of `requests` or `urllib` gets a `timeout` above 0 and of at most 300 seconds, and `str(random.random())` becomes a text of `secrets` with 16 to 64 bytes.

What the text of a query held may be bound only where one value can stand: after a comparison, `like`, `limit` or `offset`, or as one item of `values (...)` when the columns are named. Elsewhere it may have been a list, a condition or a name: `not in (%s)` with one text in it leaves out no row. In single quotes it may stand anywhere but in `in (...)`, and in `values (...)` by the same rule. An `int()` around the value has to stay, since it raises for what is no number.

A bound value has to be the one the text of the query held. When the text is built some lines above the call, the patch is a suggestion if anything between the two may have changed the value: the name is bound again, a call is given it, or, for an attribute, an item or a name of the module, any call is made at all.

Every other patch is a suggestion for a person, with each reason in the summary: it changes a guard, changes the query, adds a call that is not on the list, changes other code, changes a comment that a tool reads or that was there, or is in a file too large to compare. The author of a pull request writes that file, so the comparison ends at 100,000 nodes of its tree and is never a pass then. These reasons are given as well when no check exists for the finding. No agent gets a suggestion, and the tests are not run on it.

**A shell call turned into an argument list is a suggestion at most.** Bandit reports the new form as well, as B603 and, for a program without its whole path, B607. For a finding of B602 or of the package's own rule for a shell, the re-scan tells these two apart from other new findings when they are about the repaired call, once each and with Bandit's lowest rating. Any other new finding still refuses the patch.

Known limits:

- Many good repairs become suggestions as well, most of those of the model's own findings among them: `html.escape` around a value, another name or number on the reported line, a value of `in (...)` or `between`, a `return` that is part of the fix, a condition added to a query, a `try` around a conversion, a helper of the project that is called, a value that is converted under its own name.
- A comment of one word, or of one word with a colon, counts as one that a tool reads, but for a few such as `Note:` and `TODO:`.
- When the project has a module named like one of the list, `html.py` for example, no function of that library is on the list.
- A repair in a module that defines a trust anchor is refused, since the anchor stands for its whole module.
- The model is told slightly less than the check of the place accepts: a line added before the first of these lines passes. And a blank line added or deleted beside an equal one can count as the last of them, so it can be refused at the edge.
- `abort(413)` in a patch is refused, since the table refuses a new call of any function named `abort`.
- A repair of a line with a name that is not ASCII and that the pull request brings is refused.

## Known gaps

**C2 reads the file of the finding and no other.** So it does not see:

- a wrapper in another module whose `execute` formats its values into the statement instead of binding them;
- code in another module that changes a local variable or a library this file uses;
- a value that another module marked as SQL.

**The re-check of a patch looks at the reported call.** Another call the patch adds is refused when its name starts with `execute`, or when it is given a string built with `%`, `+`, `.format` or an f-string. A value handed over in any other form, such as `callproc(name, ...)`, `.replace`, `.join` or a string built in steps, is not refused by it. The comparison of the two files then makes the patch a suggestion.

**A method on the short list is known by its name alone.** A patch can call `x.replace(...)` or `x.strip()` on an object of the project or of the standard library whose method of that name does something else: `pathlib.Path.replace` moves a file. The same holds for an operator, an index or a loop over such an object.

**What a patch costs, and whom a new check stops, is not looked at.** `list(range(10**10))` is made of listed calls, a new check may turn everybody away, and the function that calls this one may catch what the check raises. For the same reason a new name may empty a generator that the next line reads, and a word such as `adm1n` in a new check may look like another one. A time limit makes a request fail that did not fail before, at once with `timeout=1e-9`, and what the error path does then is not looked at. The default branch's tests are all that stands behind this. A scanner's finding is not open to it but for the time limit, which is a suggestion there.

**An object with two names can change unseen.** When the caller of the function gave the same object to something else before, a call between the text of a query and the place it is run can change it without being given its name. A text or a number cannot change this way.

**An import of `pickle` or `subprocess` alone does not block.** It keeps the low rating of Bandit; what is done with the module is reported by rules of its own, also when `pickle.loads` or `subprocess.run` is only handed on. Not reported: the module under another name (`p = pickle`, then `p.loads`), `subprocess.Popen` in a `yield` or a loop over a tuple, and `Connection.recv` of `multiprocessing`, which unpickles what it gets.

Each of these gaps but the last has a test that is expected to fail (`tests/reasons`, `tests/patch_acceptance`). The sentence shown with a dismissal names the first gap as well.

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
