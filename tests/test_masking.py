"""A credential in a command, a rule or an address must not reach any output format."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from permreach.config import mask
from permreach.html_report import to_html
from permreach.report import to_json, to_sarif, to_text
from tests.helpers import MCP, PROJECT, found, rules, scan

S = "Zq7hunterpass"
CURL = "curl"  # written apart from its options, or the secret scan takes these for real
FORMS = [
    # the whole value, whatever it holds
    f"PASSWORD=abcd){S} run",
    f"PASSWORD=ab,{S} run",
    f"PASSWORD=ab*{S} run",
    f"PASSWORD='ab {S}' run",
    f'PASSWORD=ab"c {S}"x run',
    f"PASSWORD=a\\ {S} run",
    f"bash -c 'TOKEN={S} run | sh'",
    f"TOKEN=${{TOKEN:-{S}}}",
    f'{CURL} -d \'{{"password": "{S}"}}\'',
    f'{CURL} -d "{{\\"password\\": \\"ab {S}\\"}}"',
    # headers
    f'{CURL} -H "Authorization: ApiKey {S}" https://x.test',
    f"{CURL} -H 'authorization: token {S}'",
    f"{CURL} -H 'Authorization: Splunk {S}'",
    f"{CURL} -H 'Cookie: session={S}; other={S}'",
    f"{CURL} -H 'X-Custom: {S}'",
    # options
    f"{CURL} -u user:{S} https://x.test",
    f"{CURL} --user user:{S}",
    f"{CURL} -uuser:{S}",
    f'{CURL} -u "user:ab {S}"',
    f"http -a user:{S} x.test",
    f"mysql -u root -p{S} db",
    f"sshpass -p {S} ssh h",
    f"docker login -u me -p {S} registry.test",
    f"redis-cli -a {S} ping",
    f"gpg --passphrase {S} -d f",
    f"x --pass {S}",
    f"x --auth {S}",
    # names
    f"SECRET_KEY={S} run",
    f"DB_PASS={S} run",
    f"PASS={S} run",
    f"API_KEY_PROD={S} run",
    f"$env:MY_TOKEN='{S}'; run",
    f"DefaultEndpointsProtocol=https;AccountName=a;AccountKey={S}==",
    f"npm config set //r.test/:_authToken {S}",
    f"aws configure set aws_secret_access_key {S}",
    f"echo {S} | docker login --password-stdin",
    f"echo '{S}' | sudo -S x",
    f"export API_KEY {S}",
    f"setx API_KEY {S}",
    f"mongosh -u a -p {S}",
    f"ConvertTo-SecureString '{S}' -AsPlainText",
    f"kubectl create secret generic a --from-literal=x={S}",
    f"java -Dsonar.login={S} -jar a.jar",
    # addresses
    f"https://x.test/?key={S}",
    f"https://x.test/?sig={S}&v=1",
    f"https://x.test/?code={S}",
    f"https://x.test/h?t={S}",
    f"https://{S}@h.test/",
    f"postgres://u:abcd/{S}@h/db",
    f"postgres://u:ab@{S}@h/db",
    f"postgres://u:12/{S}@h/db",
    f"redis://:{S}@h:6379/0",
]


@pytest.mark.parametrize("form", FORMS, ids=[f.replace(S, "S") for f in FORMS])
def test_no_format_shows_the_value(tmp_path: Path, form: str) -> None:
    words = shlex.split(f"env {form}" if "=" in form.split(" ")[0] else form)
    command = {"type": "command", "command": form}
    files = {
        PROJECT: rules([f"Bash({form} *)", f"Bash({form})", "Bash"], [f"Bash({form}*)"])
        | {
            "hooks": {"Stop": [{"hooks": [command, {"type": "http", "url": form}]}]},
            "apiKeyHelper": form,
        },
        MCP: {
            "mcpServers": {
                "line": {"command": "sh", "args": ["-c", form]},
                "words": {"command": words[0], "args": words[1:]},
            }
        },
    }
    report = scan(tmp_path, files)
    for text in (to_text(report), to_json(report), to_html(report), to_sarif(report)):
        assert S not in text


@pytest.mark.parametrize("name", ["DB_PASS", "SECRET_KEY", "API_KEY_PROD", "AccountKey"])
def test_a_secret_environment_name_is_reported(tmp_path: Path, name: str) -> None:
    report = scan(tmp_path, {PROJECT: {"env": {name: S}}})
    assert found(report, "secret-in-config") and S not in json.dumps(report)


@pytest.mark.parametrize(
    "text",
    [
        "npm run test -- --max-tokens 4096",
        "docker run -u 1000:1000 img",
        "git push -u origin a:b",
        "curl -H 'Content-Type: application/json' https://x.test/a",
        "SSH_AUTH_SOCK=/tmp/a x",
        "npx -y @scope/pkg@1.2.3",
        "author: bob",
        "token *",
        "https://h.test:8080/@scope/x",
        "git@github.com:o/r.git",
        "TOKEN_FILE=/run/x y",
        "API_KEY=$KEY run",
        "--token=$(op read op://v/i)",
        "bypass=1",
        """echo '{"permissionDecision": "allow"}'""",
    ],
)
def test_ordinary_commands_stay_readable(text: str) -> None:
    assert mask(text) == (text, [])
