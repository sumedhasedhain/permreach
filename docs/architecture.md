# Architecture

```
settings, .mcp.json, config.toml
        |
   config.py / codex.py   read, limit, mask secrets, merge by precedence
        |
   rules.py               does this rule match this one concrete call?
        |
   analyze.py  <-- probes.py (sample calls with a reason and a source)
        |                 decide(call, configuration, mode)
   report dictionary
        |
   report.py (text, JSON, SARIF, diff)   html_report.py
```

## The one idea

A rule such as `Bash(git *)` is not judged by its text alone. permreach holds a catalogue of concrete calls, asks `decide` what the whole configuration does with each, and reports a rule when it lets a risky call through. Deny rules, ask rules, precedence and modes are therefore counted once, in one place, and a grant that a deny rule fully contains is not reported.

A rule may name options, a host or a runner first, as in `Bash(npx -y *)` or `Bash(sudo -u root python *)`. `variants` walks the rule's literal words against each sample call, steps over options and their values, looks inside runners such as `sudo` and `docker exec`, and builds a call that begins the way the rule does. `decide` still has to approve that call.

A wildcard rule that no sample call covers and that is not on the reviewed list becomes a "not assessed" finding.

The same function checks permreach's own advice. A suggested rule is shown only if it lies inside the original rule and reaches nothing in the catalogue.

`deny_gaps` runs the idea the other way: it takes a deny rule, respells the command in the ways the documentation says the rule misses, and reports the respellings that some allow rule approves.

`diff` uses it a third time. It rebuilds both rule sets from the saved reports, takes a sample call from each rule that was added or removed, and compares the two decisions. New servers, hooks and directories, a looser start mode, and protections that were switched off also count as wider.

## Decisions

- **Secrets are masked while loading.** `config.py` replaces credential values before anything else sees them, so every output format gets the masked text. Detection is a heuristic; `tests/test_masking.py` lists the forms it is held to. An argument list is masked once more as one command line, because `-p` means something only after `sshpass`.
- **One headline.** `analyze` writes the title and the sentences under it, and every format prints those.
- **No default location.** Without a named directory the program stops. It never consults the home directory variables.
- **The report is the snapshot.** The JSON report has sorted keys, no timestamp and no absolute path, so `diff` needs no second format.
- **Pure matching.** `rules.py` never touches the file system or asks the host for path rules. Windows and POSIX behaviour can both be tested on any machine.
- **No runtime dependency.** The npm packages only drive the browser checks of the HTML report.

## Read-only and offline

The program opens the named files for reading and writes only the file given to `-o`, which it refuses to place inside agent configuration. `test_only_named_directories_are_opened_and_nothing_is_sent_or_run` records every file, socket and process event with a Python audit hook. `test_inputs_are_unchanged_by_every_format` hashes the inputs before and after.

## Limits on input

2 MiB for each file, regular files only, UTF-8 only, 2,000 permission rules. Matching avoids backtracking regular expressions for wildcards; `test_hostile_patterns_stay_fast` covers that. Control characters are shown as escapes in every report, and the HTML report has no script and a content security policy that allows only its own style sheet.
