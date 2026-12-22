"""Known answers: the match and no-match tables printed in the Claude Code documentation."""

import time

import pytest

from permreach.rules import (
    Call,
    Context,
    first_match,
    match_domain,
    matches,
    normalise,
    parse_rule,
    resolve,
)

CTX = Context()
WIN = Context(home="/c/Users/alice", cwd="/c/work/app", windows=True)


def allows(raw: str, tool: str, value: str, ctx: Context = CTX, scope: str = "project") -> bool:
    return first_match([parse_rule(raw, "allow", scope)], Call(tool, value), ctx) is not None


def denies(raw: str | list[str], tool: str, value: str, ctx: Context = CTX, **kw: str) -> bool:
    raws = [raw] if isinstance(raw, str) else raw
    listed = [parse_rule(r, "deny", kw.get("scope", "project"), "f") for r in raws]
    return first_match(listed, Call(tool, value), ctx) is not None


# permissions#wildcard-patterns, both columns of the table
@pytest.mark.parametrize(
    ("rule", "yes", "no"),
    [
        ("npm run build", ["npm run build"], ["npm run build --watch"]),
        ("npm run *", ["npm run build", "npm run test --watch", "npm run"], ["npm install"]),
        (
            "git log * main",
            ["git log --oneline main", "git log -5 main", "git log --output=f main"],
            ["git log main", "git push origin main"],
        ),
        (
            "git * main",
            ["git merge main", "git push origin main", "git -c core.fsmonitor=x diff main"],
            ["git log"],
        ),
        ("* --version", ["node --version", "bash -c 'echo hi' --version"], ["node -v"]),
        ("ls *", ["ls -la", "ls"], ["lsof"]),
        ("ls*", ["ls -la", "lsof"], []),
        ("* --help *", ["npm --help x"], ["npm --help"]),
        ("ls:*", ["ls -la", "ls"], ["lsof"]),
        ("git:* push", [], ["git push", "git x push"]),
        ("*", ["anything at all"], []),
    ],
)
def test_bash_wildcard_table(rule: str, yes: list[str], no: list[str]) -> None:
    for command in yes:
        assert allows(f"Bash({rule})", "Bash", command), command
    for command in no:
        assert not allows(f"Bash({rule})", "Bash", command), command


def test_bash_wrappers_and_runners() -> None:
    assert allows("Bash(npm test *)", "Bash", "timeout 30 npm test")
    assert allows("Bash(npm test *)", "Bash", "nohup nice npm test x")
    assert not allows("Bash(npm test *)", "Bash", "command -v npm test")
    assert not allows("Bash(rm *)", "Bash", "npx rm x")


def test_exec_wrappers_and_find_actions_need_an_exact_rule() -> None:
    assert not allows("Bash(watch *)", "Bash", "watch ls")
    assert allows("Bash(find *)", "Bash", "find . -name x")
    assert not allows("Bash(find *)", "Bash", "find . -delete")
    assert allows("Bash(find build -type f -delete)", "Bash", "find build -type f -delete")


# permissions#what-a-bash-rule-doesnt-match
@pytest.mark.parametrize(
    ("rule", "stops", "misses"),
    [
        ("curl *", "curl https://example.com", ["/usr/bin/curl https://example.com"]),
        ("rm *", "rm -rf build/", ["/bin/rm -rf build/", "bash -c 'rm -rf build/'"]),
        ("git push *", "git push origin main", ["git -C . push origin main"]),
    ],
)
def test_bash_deny_limits(rule: str, stops: str, misses: list[str]) -> None:
    assert denies(f"Bash({rule})", "Bash", stops)
    assert not any(denies(f"Bash({rule})", "Bash", command) for command in misses)


def test_powershell_aliases_and_case() -> None:
    for command in ("Get-ChildItem x", "gci x", "ls x", "DIR x"):
        assert allows("PowerShell(Get-ChildItem *)", "PowerShell", command)
    assert denies("PowerShell(Remove-Item *)", "PowerShell", "rm x")
    assert not allows("Bash(ls *)", "PowerShell", "ls x")


# permissions#how-deep-a-pattern-matches
@pytest.mark.parametrize(
    ("rule", "kind", "top", "nested"),
    [
        ("Edit(src/**)", "allow", True, False),
        ("Edit(src/**)", "deny", True, True),
        ("Edit(/src/**)", "allow", True, False),
        ("Edit(/src/**)", "deny", True, False),
        ("Edit(**/src/**)", "allow", True, True),
        ("Edit(**/src/**)", "deny", True, True),
    ],
)
def test_path_depth_table(rule: str, kind: str, top: bool, nested: bool) -> None:
    check = allows if kind == "allow" else denies
    assert check(rule, "Edit", "src/app.ts") is top
    assert check(rule, "Edit", "vendor/pkg/src/lib.js") is nested


# permissions#how-path-patterns-match and #where-a-pattern-anchors
def test_path_anchors() -> None:
    assert allows("Read(//Users/alice/secrets/**)", "Read", "/Users/alice/secrets/a/b")
    assert not allows("Read(/Users/alice/file)", "Read", "/Users/alice/file")
    assert allows("Read(~/Documents/*.pdf)", "Read", "~/Documents/a.pdf")
    assert not allows("Read(~/Documents/*.pdf)", "Read", "~/Documents/sub/a.pdf")
    assert allows("Edit(/docs/**)", "Edit", "docs/a.md")
    assert not allows("Edit(/docs/**)", "Edit", "/docs/a.md")
    assert denies("Read(/secrets/**)", "Read", "~/.claude/secrets/x", scope="user")
    assert not denies("Read(/secrets/**)", "Read", "secrets/x", scope="user")
    assert allows("Edit(src/*)", "Edit", "src/deep/a.ts")
    assert allows("Edit(./Finance (2024)/**)", "Edit", "Finance (2024)/q1.csv")


def test_bare_filename_matches_at_any_depth_under_the_anchor() -> None:
    for rule in ("Read(.env)", "Read(**/.env)"):
        assert denies(rule, "Read", ".env")
        assert denies(rule, "Read", "a/b/.env")
        assert not denies(rule, "Read", "/elsewhere/.env")
    assert denies("Read(//**/.env)", "Read", "/elsewhere/.env")
    extra = Context(extra_dirs=("/data",))
    assert denies("Read(.env)", "Read", "/data/x/.env", extra)


def test_windows_paths_are_normalised() -> None:
    assert resolve("C:\\Users\\alice", WIN) == "/c/Users/alice"
    assert denies("Read(//c/**/.env)", "Read", "C:\\work\\app\\.env", WIN)
    assert not denies("Read(//c/**/.env)", "Read", "D:\\x\\.env", WIN)
    assert denies("Read(//**/.env)", "Read", "D:\\x\\.env", WIN)
    assert allows("Edit(src\\**)", "Edit", "C:\\work\\app\\src\\a.ts", WIN)
    assert denies("Read(~/.ssh/**)", "Read", "C:\\Users\\alice\\.ssh\\id", WIN)


def test_negated_patterns() -> None:
    listed = ["Read(*.env)", "Read(!sample.env)"]
    assert denies(listed, "Read", "a/prod.env")
    assert not denies(listed, "Read", "a/sample.env")
    assert denies(listed[::-1], "Read", "sample.env")  # listed first, it carves nothing out
    assert denies(["Read(~/notes/**)", "Read(!~/notes/public/**)"], "Read", "~/notes/public/a")
    assert denies(["Read(secrets/**)", "Read(!secrets/public/**)"], "Read", "secrets/public/a")
    other_file = [
        parse_rule("Read(./.env)", "deny", "managed", "m"),
        parse_rule("Read(!.env)", "deny", "project", "p"),
    ]
    assert first_match(other_file, Call("Read", ".env"), CTX)


def test_read_and_edit_rules_cover_related_tools() -> None:
    assert denies("Read(./.env)", "Edit", ".env")
    assert denies("Read(./.env)", "Write", ".env")
    assert not denies("Read(./.env)", "NotebookEdit", ".env")
    assert denies("Edit(./x)", "NotebookEdit", "x")
    assert not denies("Edit(./x)", "Read", "x")
    assert allows("Edit(/src/**)", "Read", "src/a")
    cat = Call("Bash", "cat .env", (("read", ".env"),))
    assert first_match([parse_rule("Read(./.env)", "deny")], cat, CTX)


def test_star_form_of_a_file_tool_stays_in_the_working_directories() -> None:
    assert allows("Edit(*)", "Edit", "a/b") and not allows("Edit(*)", "Edit", "~/x")
    assert allows("Edit", "Edit", "~/x")
    assert denies("Read(*)", "Read", "~/x")


# permissions#webfetch
@pytest.mark.parametrize(
    ("pattern", "host", "expected"),
    [
        ("example.com", "example.com", True),
        ("example.com", "EXAMPLE.com.", True),
        ("example.com", "api.example.com", False),
        ("*.example.com", "api.example.com", True),
        ("*.example.com", "a.b.example.com", True),
        ("*.example.com", "example.com", False),
        ("*", "anything.test", True),
        ("example.*", "example.org", True),
        ("example.*", "example.evil.com", False),
    ],
)
def test_domains(pattern: str, host: str, expected: bool) -> None:
    assert match_domain(f"domain:{pattern}", host) is expected


def test_mcp_and_tool_globs() -> None:
    assert allows("mcp__puppeteer", "mcp__puppeteer__navigate", "")
    assert allows("mcp__puppeteer__*", "mcp__puppeteer__navigate", "")
    assert allows("mcp__github__get_*", "mcp__github__get_issue", "")
    assert not allows("mcp__github__get_*", "mcp__github__delete", "")
    assert denies("mcp__*", "mcp__any__tool", "") and denies("*", "Bash", "ls")
    for dead in ("*", "B*", "mcp__*"):
        assert parse_rule(dead, "allow").dead and not allows(dead, "Bash", "ls")


@pytest.mark.parametrize(
    ("raw", "kind", "reason"),
    [
        ("Bash(ls) x", "deny", "malformed"),
        ("Bash(ls", "deny", "malformed"),
        ("", "allow", "malformed"),
        ("Bash()", "allow", "malformed"),
        ("Bsh", "deny", "no Claude Code tool"),
        ("Write(docs/**)", "deny", "Edit(docs/**)"),
        ("Grep(docs/**)", "deny", "Read(docs/**)"),
        ("mcp__a__b(x:y)", "deny", "parentheses"),
        ("Bash(command:rm *)", "deny", "not a matchable parameter"),
        ("Read(C:\\x\\.env)", "deny", "Read(//c/x/.env)"),
        ("WebFetch(https://x.test)", "allow", "domain:"),
        ("Read(!a)", "allow", "carves"),
    ],
)
def test_rules_without_effect(raw: str, kind: str, reason: str) -> None:
    rule = parse_rule(raw, kind)
    assert reason in rule.dead
    assert not matches(rule, Call("Bash", "rm x"), CTX)


@pytest.mark.parametrize("raw", ["Bash(command:*)", "Write", "Write(*)", "Bash(echo (a))"])
def test_similar_rules_that_do_work(raw: str) -> None:
    assert parse_rule(raw, "deny").dead == ""


def test_normalise_joins_equal_spellings() -> None:
    assert normalise("Bash(ls:*)") == normalise("Bash(ls *)")
    assert normalise("Bash(*)") == "Bash"
    assert normalise("Edit(*)") == "Edit(*)"  # differs from the bare name


def test_hostile_patterns_stay_fast() -> None:
    begin = time.perf_counter()
    assert not allows("Bash(" + "a*" * 2000 + "b)", "Bash", "a" * 4000)
    assert not denies("Read(//" + "**/" * 400 + "x)", "Read", "/a" * 400)
    assert not denies("Read(" + "*a" * 60 + "b)", "Read", "a" * 200)
    assert time.perf_counter() - begin < 30
