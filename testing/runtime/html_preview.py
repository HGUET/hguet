"""Generate portable HTML from independent SDK transactions; validate passive markup."""
import argparse
from html.parser import HTMLParser
import json
import hashlib
from pathlib import Path
import subprocess
import tempfile

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import Message
from solders.pubkey import Pubkey
from solders.system_program import TransferParams, transfer
from solders.transaction import Transaction

ROOT = Path(__file__).resolve().parents[2]
TOKEN = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")


class PassiveMarkup(HTMLParser):
    allowed = {
        "html", "head", "meta", "title", "style", "body", "main", "header", "section",
        "footer", "p", "h1", "h2", "h3", "h4", "nav", "a", "dl", "dt", "dd", "div",
        "span", "table", "thead", "tbody", "tr", "th", "td", "article", "strong",
        "small", "code", "ul", "li", "details", "summary",
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids = set()
        self.links = []
        self.csp = None

    def handle_starttag(self, tag, attrs):
        assert tag in self.allowed, tag
        values = dict(attrs)
        for key, value in attrs:
            assert not key.startswith("on"), key
            assert key not in {"src", "srcset", "action", "formaction", "style", "ping"}, key
            if key == "href":
                assert tag == "a" and value.startswith("#"), value
                self.links.append(value[1:])
            if key == "id":
                assert value not in self.ids, value
                self.ids.add(value)
        if tag == "meta" and values.get("http-equiv", "").lower() == "content-security-policy":
            self.csp = values["content"]

    def verify(self):
        assert self.csp and "default-src 'none'" in self.csp
        assert {"analysis", "limitations", "evidence"} <= self.ids
        assert set(self.links) <= self.ids, set(self.links) - self.ids


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--hguet", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.hguet.resolve()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    report_dir = args.out.parent / "html-reports"
    report_dir.mkdir(exist_ok=True)
    cases = []
    registry = Registry()
    for name in ("programs", "flow", "authority"):
        schema = json.loads((ROOT / "protocol" / name / "v1" / "report.schema.json").read_text())
        registry = registry.with_resource(f"urn:hguet:{name}:v1", Resource.from_contents(schema))
    schema = json.loads((ROOT / "protocol/report/v2/report.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, registry=registry)

    payer = Keypair()
    receiver, source, delegate = (Pubkey.new_unique() for _ in range(3))
    block = Hash.new_unique()

    def tx(amount, approval=False):
        instructions = [transfer(TransferParams(from_pubkey=payer.pubkey(),
                                              to_pubkey=receiver, lamports=amount))]
        if approval:
            instructions.append(Instruction(TOKEN, b"\x04" + (99).to_bytes(8, "little"),
                [AccountMeta(source, False, True), AccountMeta(delegate, False, False),
                 AccountMeta(payer.pubkey(), True, False)]))
        message = Message.new_with_blockhash(instructions, payer.pubkey(), block)
        return bytes(Transaction([payer], message, block))

    def run(arguments, data=None):
        return subprocess.run([str(binary), *arguments], input=data, capture_output=True, timeout=20)

    def record(name):
        cases.append({"case":name,"comparison":"PASS"})
        args.out.write_text(json.dumps({"cases":cases,"acceptance":"INCOMPLETE"},indent=2))

    before, after = tx(100), tx(1000, True)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "before.bin"
        path.write_bytes(before)
        for command, inputs, title, expected in [
            ("report", ["-"], "Transaction Intelligence", ["Declared asset movements", "Declared authority changes", "set_delegate", "1000"]),
            ("programs", ["-"], "Program Intelligence", ["DECODED_DECLARATION", "system"]),
            ("flow", ["-"], "Asset Flow Intelligence", ["Declared asset movements", "1000", str(receiver)]),
            ("authority", ["-"], "Authority Intelligence", ["set_delegate", str(delegate), "99"]),
            ("diff", [str(path), "-"], "Semantic Transaction Diff", ["MESSAGE_CHANGED", "asset_movement", "authority_change"]),
        ]:
            arguments = [command, *inputs, "--offline"]
            default = run(arguments, after)
            explicit = run([*arguments, "--json"], after)
            assert default.returncode == explicit.returncode == 0
            data = json.loads(default.stdout)
            assert data == json.loads(explicit.stdout)
            if command == "report":
                validator.validate(data)
                assert data['schema_version'] == 2 and data['signature_status'] == 'verified'
                assert data['transaction_sha256'] == hashlib.sha256(after).hexdigest()
                assert data['signature_count'] == data['required_signatures'] == 1
                unsigned = bytearray(after)
                unsigned[1:65] = bytes(64)
                invalid = bytearray(after)
                invalid[1] ^= 1
                for raw, status in ((unsigned, 'unsigned'), (invalid, 'invalid')):
                    result = run(arguments, raw)
                    assert result.returncode == 0
                    changed = json.loads(result.stdout)
                    validator.validate(changed)
                    assert changed['signature_status'] == status
                    assert changed['transaction_sha256'] == hashlib.sha256(raw).hexdigest()
                    assert changed['transaction_sha256'] != data['transaction_sha256']
                    assert changed['message_sha256'] == data['message_sha256']
                    assert changed['signing_authorization'] == 'NOT_AUTHORIZED'
                    assert not changed['execution_proven']
                    rendered = run([*arguments, '--html'], raw)
                    assert rendered.returncode == 0 and status.encode() in rendered.stdout

                second = Keypair()
                multi = Message.new_with_blockhash([
                    transfer(TransferParams(from_pubkey=payer.pubkey(), to_pubkey=receiver, lamports=1)),
                    transfer(TransferParams(from_pubkey=second.pubkey(), to_pubkey=receiver, lamports=2)),
                ], payer.pubkey(), block)
                signed = bytes(Transaction([payer, second], multi, block))
                partial = bytearray(signed)
                partial[65:129] = bytes(64)
                bad_partial = bytearray(partial)
                bad_partial[1] ^= 1
                snapshots = []
                for raw, status in ((signed, "verified"), (partial, "partially_signed"), (bad_partial, "invalid")):
                    response = run(arguments, raw)
                    assert response.returncode == 0
                    snapshot = json.loads(response.stdout)
                    validator.validate(snapshot)
                    assert snapshot["signature_status"] == status
                    assert snapshot["required_signatures"] == snapshot["signature_count"] == 2
                    assert snapshot["transaction_sha256"] == hashlib.sha256(raw).hexdigest()
                    assert snapshot["signing_authorization"] == "NOT_AUTHORIZED"
                    assert not snapshot["execution_proven"]
                    snapshots.append(snapshot)
                assert len({s["message_sha256"] for s in snapshots}) == 1
                assert len({s["transaction_sha256"] for s in snapshots}) == 3
                assert data["message_sha256"] == data["wire"]["message_sha256"] == data["authority"]["message_sha256"]
                assert data["wire"] == json.loads(run(["flow", "-", "--offline"], after).stdout)
                assert data["authority"] == json.loads(run(["authority", "-", "--offline"], after).stdout)
            p = run([*arguments, "--html"], after)
            assert p.returncode == 0, p.stderr
            html = p.stdout.decode("utf-8")
            assert html.startswith("<!doctype html>")
            assert title in html and "NOT_AUTHORIZED" in html
            assert all(value in html for value in expected), expected
            assert "<script" not in html.lower()
            markup = PassiveMarkup()
            markup.feed(html)
            markup.close()
            markup.verify()
            assert len(markup.links) > 3, command
            (report_dir / f"{command}.html").write_text(html, encoding="utf-8")
            record(command + "_standalone_html")

        for command, inputs in [("report", ["-"]), ("programs", ["-"]), ("flow", ["-"]),
                                ("authority", ["-"]), ("diff", [str(path), "-"])]:
            p = run([command, *inputs, "--offline", "--html", "--json"], after)
            assert p.returncode == 40
            assert json.loads(p.stdout)["signing_authorization"] == "NOT_AUTHORIZED"
        record("format_conflicts_preserve_error_contract")

        p = run(["flow", "-", "--offline", "--html"], b"\xff")
        assert p.returncode == 40 and json.loads(p.stdout)["kind"] == "hguet_flow_error"
        record("invalid_wire_is_not_a_successful_html_report")

    args.out.write_text(json.dumps({"cases":cases,"mandatory_count":7,
                                    "passed_count":len(cases),"acceptance":"PASS"},indent=2))
    print("PASS: 7 standalone HTML CLI comparisons; 5 actual generated reports preserved")


if __name__ == "__main__":
    main()
