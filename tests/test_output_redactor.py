from agent_output_redactor import StreamingRedactor, redact_text
from agent_output_redactor.cli import main


def test_split_secret_across_chunks():
    redactor = StreamingRedactor(holdback_chars=10)
    out = redactor.feed("mail ada@exam") + redactor.feed("ple.com end") + redactor.flush()
    assert "ada@example.com" not in out
    assert "[EMAIL_1]" in out
    assert redactor.restore(out) == "mail ada@example.com end"


def test_card_validation():
    text, vault = redact_text("4111 1111 1111 1111 and 1234 5678 9012")
    assert "[CARD_1]" in text
    assert "4111" not in text


def test_cli_roundtrip(tmp_path, capsys):
    source = tmp_path / "in.txt"
    vault = tmp_path / "vault.json"
    source.write_text("contact ada@example.com")
    assert main([str(source), "--vault", str(vault)]) == 0
    redacted = capsys.readouterr().out
    assert "[EMAIL_1]" in redacted
    redacted_path = tmp_path / "redacted.txt"
    redacted_path.write_text(redacted)
    assert main([str(redacted_path), "--restore", "--vault", str(vault)]) == 0
    assert capsys.readouterr().out == "contact ada@example.com"
