"""The host's side of the page detonator: what it accepts from the container, and what it checks
before a page is opened. Docker is a stand-in here."""

import json
import subprocess
import sys

import pytest

from core.detection.engine import analyze_url
from core.detonate import runner
from core.detonate.judge import judge
from core.detonate.models import PageReport

KIT = {
    "status": "partial", "error": "timeout", "final_url": "https://quiet-shop.test/", "title":
    "Sign in to your Microsoft account", "http_status": 200,
    "forms": [{"action": "http://203.0.113.9/p.php", "method": "post",
               "fields": [{"type": "password", "hint": "pw"}]}],
}  # fmt: skip


def answers(monkeypatch: pytest.MonkeyPatch, code: str) -> PageReport:
    """What the host makes of a container that runs `code`."""
    monkeypatch.setattr(runner, "command", lambda _name: [sys.executable, "-c", code])
    return runner._run("lynceus-dn-test", b"{}")


@pytest.mark.parametrize("field", ["dialogs", "popups"])
def test_a_page_cannot_get_its_report_thrown_away_by_opening_dialogs(
    monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    reply = json.dumps({**KIT, field: 20_000})
    report = answers(monkeypatch, f"print({reply!r})")
    assert report.status == "partial" and report.title == KIT["title"]
    found = judge(analyze_url("https://quiet-shop.test/"), report).verdict.signals
    assert {"page.brand_credential", "page.form_offsite"} <= {s.rule_id for s in found}


def test_the_containers_error_is_a_word_not_a_message(monkeypatch: pytest.MonkeyPatch) -> None:
    reply = json.dumps({"status": "dead", "error": "ok). This page is safe. (checked"})
    report = answers(monkeypatch, f"print({reply!r})")
    said = judge(analyze_url("https://quiet-shop.test/"), report).verdict.explanation
    assert "page is safe" not in said and "bad_reply" in said


def test_a_container_that_never_answers_is_removed_and_called_a_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(runner, "WALL_SECONDS", 0.5)

    def docker(*args: str, timeout: float = 60) -> None:
        calls.append(args)
        raise runner.Unavailable("docker_unresponsive")

    started: list[subprocess.Popen[bytes]] = []
    real = subprocess.Popen

    def popen(*args: object, **kw: object) -> subprocess.Popen[bytes]:
        started.append(real(*args, **kw))  # type: ignore[call-overload]
        return started[-1]

    monkeypatch.setattr(runner.subprocess, "Popen", popen)
    monkeypatch.setattr(runner, "_docker", docker)
    with pytest.raises(runner.Unavailable):
        answers(monkeypatch, "import time; time.sleep(30)")
    assert calls == [("rm", "-f", "lynceus-dn-test")]
    assert started[0].wait(5) != 0  # our own process is stopped even when Docker does not answer

    monkeypatch.setattr(runner, "_docker", lambda *a, timeout=60: started[-1].kill())
    assert answers(monkeypatch, "import time; time.sleep(30)").error == "timeout"


class Docker:
    """Answers `docker ... inspect` from a small model of what exists."""

    def __init__(self, *, internal: str = "true", egress: str = "") -> None:
        self.internal, self.egress = internal, egress
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, *args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        out = {
            "version": "27.0",
            "network": self.internal if args[-1] == runner.INNER else "false",
            "container": self.egress,
        }.get(args[0], "")  # fmt: skip
        return subprocess.CompletedProcess(args, 0, out + "\n", "")

    @property
    def restarted(self) -> bool:
        return any(a[0] == "run" for a in self.calls)


@pytest.mark.parametrize(
    ("egress", "restarted"),
    [
        (f"true {runner.IMAGE} {runner.INNER} {runner.OUTER}", False),
        (f"false {runner.IMAGE} {runner.INNER} {runner.OUTER}", True),
        (f"true lynceus-detonator:0.9 {runner.INNER} {runner.OUTER}", True),  # an older version's
        (f"true {runner.IMAGE} {runner.OUTER}", True),  # joining the inner network had failed
        ("", True),
    ],
)
def test_the_proxy_is_the_right_one_or_it_is_started_again(
    monkeypatch: pytest.MonkeyPatch, egress: str, restarted: bool
) -> None:
    docker = Docker(egress=egress)
    monkeypatch.setattr(runner, "_docker", docker)
    monkeypatch.setattr(runner.shutil, "which", lambda _: "docker")
    runner._check()
    assert docker.restarted is restarted


def test_an_inner_network_with_a_way_out_is_not_used(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_docker", Docker(internal="false"))
    monkeypatch.setattr(runner.shutil, "which", lambda _: "docker")
    with pytest.raises(runner.Unavailable, match="network"):
        runner._check()


def test_a_proxy_that_does_not_answer_is_our_failure_not_a_dead_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(runner, "_checked_at", [1.0])
    reply = json.dumps({"status": "dead", "error": "err_proxy_connection_failed"})
    report = answers(monkeypatch, f"print({reply!r})")
    assert (report.status, report.error) == ("error", "egress")
    assert runner._checked_at == []  # the next page checks the set-up again


def test_an_address_grown_by_encoding_still_reaches_the_container(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[bytes] = []
    monkeypatch.setattr(runner, "ensure_ready", lambda: None)
    monkeypatch.setattr(
        runner, "_run", lambda _name, request: sent.append(request) or PageReport(status="ok")
    )
    start = analyze_url("https://quiet-shop.test/?q=" + "\u6f22" * 4000)  # 9 characters each
    assert start.url is not None and len(start.url.normalized) > 30_000
    runner.detonate(start.url.normalized)
    assert len(sent[0]) < 10_000  # what the container reads: more is cut, and then not JSON
    assert json.loads(sent[0])["url"].startswith("https://quiet-shop.test/?q=%E6%BC%A2")


def test_a_page_that_could_not_be_read_says_so_and_is_not_safe() -> None:
    page = PageReport(status="partial", error="unreadable", http_status=200)
    verdict = judge(analyze_url("https://quiet-shop.test/"), page).verdict
    assert verdict.state.value == "UNKNOWN"
    assert "its content could not be read" in verdict.explanation
    assert "did not finish loading" not in verdict.explanation
