"""Deep review of the deploy scripts: an upgrade that leaves you unprotected or on old parser code,
an uninstall that leaves its registration behind, settings damaged by the wrong encoding, and
folder permissions the check did not see. The order of the steps is read from the text (it can be
checked anywhere); what PowerShell itself does is checked on Windows only, in a temp folder."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from pshelp import clean_env

DEPLOY = Path(__file__).parents[2] / "deploy"
windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell scripts")


def text(name: str) -> str:
    return (DEPLOY / name).read_text(encoding="utf-8")


def ps(script: str) -> str:
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
         f"$ErrorActionPreference = 'Stop'; . '{DEPLOY / 'Acl.ps1'}'; {script}"],
        capture_output=True, text=True, timeout=120, env=clean_env(),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def test_an_upgrade_stops_the_agent_only_after_everything_is_built() -> None:
    script = text("install.ps1")
    stop = script.index("Stop-FromInstall 'Lynceus.Agent'")
    assert script.index("dotnet publish") < stop and script.index("node build.mjs") < stop
    assert stop < script.index("tasks.py deps") < script.index("Copy-Item (Join-Path $stage")
    assert "taskkill" not in script  # there is no other place that stops it


def test_an_upgrade_renews_the_libraries_and_the_sandbox_when_the_checkout_changed() -> None:
    script = text("install.ps1")
    assert "Test-Path (Join-Path $repo '.sandbox')" not in script  # "it is there" says nothing
    assert re.search(r"-not \(Test-Stamp \$depsMark \$depsStamp\)\)", script)
    assert re.search(r"-not \(Test-Stamp \$sandboxMark \$sandboxStamp\)\)", script)
    assert r"core\sandbox\guest" in script and "requirements-sandbox.txt" in script


@pytest.mark.parametrize(
    "name", ["install.ps1", "uninstall.ps1", "go-live.ps1", "msi/Setup.ps1", "msi/Cleanup.ps1"]
)
def test_the_scripts_wait_for_the_agent_to_register_or_unregister(name: str) -> None:
    """The agent is a program without a console: PowerShell goes on at once unless its output is
    piped. The uninstaller then deleted the program while it was still removing its entries."""
    calls = re.findall(r"^.*& \$agentExe --(?:un)?install\b.*$", text(name), re.MULTILINE)
    assert calls
    for call in calls:
        assert re.search(r"--(?:un)?install \| (?:Out-Null|ForEach-Object)", call), call


@pytest.mark.parametrize("name", ["Acl.ps1", "go-live.ps1", "msi/Setup.ps1"])
def test_the_settings_are_read_as_the_utf_8_they_are_written_in(name: str) -> None:
    reads = [line for line in text(name).splitlines() if "Get-Content" in line and "onfig" in line]
    assert reads and all("-Encoding UTF8" in line for line in reads), reads


@windows
def test_a_folder_name_with_other_letters_survives_a_change_of_the_settings(tmp_path: Path) -> None:
    """Windows PowerShell reads a file without a byte order mark as the local code page: a watched
    folder such as C:\\Users\\Józef\\Pobrane was written back damaged and no longer watched."""
    config = tmp_path / "agent.json"
    watched = "C:\\Users\\Józef\\Загрузки"
    config.write_text(json.dumps({"WatchFolders": [watched]}, ensure_ascii=False), encoding="utf-8")
    out = ps(f"Set-AgentCoreConfig -ConfigPath '{config}' -Python 'C:\\p.exe' -WorkingDir 'C:\\x'")
    assert out == "written"
    assert json.loads(config.read_text(encoding="utf-8"))["WatchFolders"] == [watched]


@windows
def test_a_grant_meant_only_for_the_files_inside_is_seen(tmp_path: Path) -> None:
    folder = tmp_path / "checkout"
    folder.mkdir()
    grant = subprocess.run(
        ["icacls", str(folder), "/grant", "*S-1-5-11:(OI)(CI)(IO)(GA)"],
        capture_output=True, text=True,
    )  # fmt: skip
    assert grant.returncode == 0, grant.stdout
    assert "Authenticated Users" in ps(f"(Get-ChangeableByOthers '{folder}') -join ','")


@windows
def test_a_copy_made_from_an_older_checkout_is_told_from_a_current_one(tmp_path: Path) -> None:
    guest = tmp_path / "guest" / "deep"
    guest.mkdir(parents=True)
    lock = tmp_path / "lock.txt"
    lock.write_text("a==1", encoding="utf-8")
    (guest / "worker.py").write_text("old", encoding="utf-8")
    mark = tmp_path / "mark.txt"
    stamp = f"$s = Get-FilesStamp '{tmp_path / 'guest'}', '{lock}'; "
    test = f"Test-Stamp '{mark}' $s"
    assert ps(stamp + test) == "False"  # nothing recorded yet
    assert ps(stamp + f"[IO.File]::WriteAllText('{mark}', $s); " + test) == "True"
    (guest / "worker.py").write_text("new", encoding="utf-8")
    assert ps(stamp + test) == "False"
    (guest / "worker.py").write_text("old", encoding="utf-8")
    assert ps(stamp + test) == "True"
    lock.write_text("a==2", encoding="utf-8")
    assert ps(stamp + test) == "False"


@windows
@pytest.mark.parametrize(
    "name", sorted(p.relative_to(DEPLOY).as_posix() for p in DEPLOY.rglob("*.ps1"))
)
def test_every_script_parses(name: str) -> None:
    script = (
        "$errors = $null; [void][Management.Automation.Language.Parser]::ParseFile("
        f"'{DEPLOY / name}', [ref]$null, [ref]$errors); $errors | ForEach-Object {{ $_.Message }}"
    )
    assert ps(script) == ""
