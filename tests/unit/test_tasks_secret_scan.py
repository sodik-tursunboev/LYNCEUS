"""The commit hook scans every staged file that will exist after the commit, whatever its name."""

import subprocess
from pathlib import Path

import pytest

import tasks


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    def git(*args: str) -> None:
        who = ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "core.hooksPath="]
        subprocess.run(["git", *who, *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    (tmp_path / "old.py").write_text("line\n" * 50, encoding="utf-8")
    (tmp_path / "gone.py").write_text("x\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "first")
    git("mv", "old.py", "new.py")
    with (tmp_path / "new.py").open("a", encoding="utf-8") as f:
        f.write("a line added with the rename\n")
    (tmp_path / "caf\u00e9 menu.py").write_text("y\n", encoding="utf-8")
    git("rm", "-q", "gone.py")
    git("add", ".")
    monkeypatch.setattr(tasks, "ROOT", tmp_path)
    return tmp_path


def scanned(monkeypatch: pytest.MonkeyPatch, call: str) -> set[str]:
    seen: set[str] = set()

    def run(task: str, extra: list[str]) -> int:
        seen.update(extra if task == "secrets" else [])
        return 0

    monkeypatch.setattr(tasks, "run", run)
    assert tasks.main([call]) == 0
    return seen


@pytest.mark.parametrize("call", ["precommit", "scan-all"])
def test_renamed_and_non_ascii_files_are_scanned(
    repo: Path, monkeypatch: pytest.MonkeyPatch, call: str
) -> None:
    names = scanned(monkeypatch, call)
    assert names == {"new.py", "caf\u00e9 menu.py"}
    assert all((repo / name).is_file() for name in names)


def test_a_file_changed_after_it_was_staged_stops_the_commit(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (repo / "new.py").write_text("the staged text held a secret, this one does not\n", "utf-8")
    monkeypatch.setattr(tasks, "run", lambda task, extra: 0)
    assert tasks.main(["precommit"]) == 1
    assert "new.py" in capsys.readouterr().out
