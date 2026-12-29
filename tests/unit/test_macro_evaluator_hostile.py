"""A macro may hold any amount of dead code. None of it may keep the evaluator from the part that
runs, use up its time or memory, or end it with an error: what the macro builds would stay unseen.
"""

import tracemalloc

import contentscan
import pytest
import vbaanalyze
import vbaeval
from test_guest_time import quick

BUILT = "powershell -w hidden -enc"
RUNS = 'Sub AutoOpen()\nx = "powershell -w " & "hidden -enc"\nShell x, 0\nEnd Sub\n'


def built(text: str) -> vbaeval.EvalResult:
    found = quick(lambda: vbaeval.evaluate(text))
    assert isinstance(found, vbaeval.EvalResult)
    return found


def sub(body: str, name: str = "unused") -> str:
    return f"Sub {name}()\n{body}\nEnd Sub\n"


IN_FRONT = {  # in the same procedure, before the line that matters
    "a list given to a text function": "y = LCase(Array(1, 2))",
    "a list joined into text": 'y = Replace(Array(1), "a", "b")\ny = Join(Array(Array(1)), "")',
    "brackets nested too deep": "y = " + "(" * 3000 + "1" + ")" * 3000,
    "brackets that never close": "y = " + "(" * 3000 + "1",
    "calls nested too deep": "y = " + "Len(" * 900 + "1" + ")" * 900,
    "a sum of 5,000 terms": "y = 1" + "+1" * 5000,
    "a negated chain": "y = " + "-" * 5000 + "1",
    "a power that explodes": "y = 9\nFor i = 1 To 40\ny = y * y\nNext",
    "powers of powers": "y = 9 ^ 63 ^ 63 ^ 63\ny = (9 ^ 63) ^ 63",
    "text that grows by replacing": 'y = "aaaaaaaa"\nFor i = 1 To 30\ny = Replace(y, "a", y)\nNext',
    "text that grows by joining": 'z = Split(Space(200000), " ")\ny = Join(z, Space(200000))',
    "a number of a million digits": "y = CDbl(1" + "0" * 5000 + ")\ny = 1" + "0" * 5000,
    "text of a million digits": 'y = Val("1' + "0" * 5000 + '") & "a"',
    "not a number": 'y = CLng("1e400")\ny = Int(1e400 - 1e400)\ny = 1e400 - 1e400 & "a"',
    "a huge rounding": "y = Round(1.5, 1000000000000)\ny = Round(15, -1000000000)",
}


@pytest.mark.parametrize("name", sorted(IN_FRONT))
def test_dead_code_in_front_does_not_hide_what_follows(name: str) -> None:
    text = RUNS.replace("Sub AutoOpen()\n", f"Sub AutoOpen()\n{IN_FRONT[name]}\n")
    assert any(BUILT in s for s in built(text).strings)


@pytest.mark.parametrize("name", sorted(IN_FRONT))
def test_dead_code_in_another_procedure_does_not_either(name: str) -> None:
    for text in (sub(IN_FRONT[name], "document_open") + RUNS, RUNS + sub(IN_FRONT[name])):
        assert any(BUILT in s for s in built(text).strings)


OPEN = {  # blocks without their end; a compiler never sees them inside "#If 0"
    "if": "#If 0 Then\nIf a Then\n#End If",
    "for": "For i = 1 To 2",
    "do": "Do",
    "while": "While a",
    "with": "With a",
    "select": "Select Case a\nCase 1",
    "a type": "Type t",
    "four hundred ifs": "If a Then\n" * 400,
    "four hundred complete ifs": "If a Then\n" * 400 + "End If\n" * 400,
}


@pytest.mark.parametrize("name", sorted(OPEN))
def test_a_block_without_its_end_does_not_swallow_the_next_procedure(name: str) -> None:
    text = sub(OPEN[name]) + RUNS
    assert any(BUILT in s for s in built(text).strings)
    st = contentscan._State()  # noqa: SLF001
    vbaanalyze.analyze([text], st)
    assert st.counts["macro_autoexec_reaches_sink"] == 1


HEAVY = {
    "four hundred texts of 256 KB": "\n".join(
        f"a{i} = String(262144, 65) & {i}" for i in range(400)
    ),
    "an array of long texts": "Dim a(9000)\nFor i = 1 To 9000\na(i) = String(262144, 65) & i\nNext",
    "big lists": "\n".join(f'a{i} = Split(Space(190000), " ")' for i in range(400)),
    "slow text work": "s = Space(262144)\nFor i = 1 To 90000\n"
    'n = Len(Join(Split(Replace(s, " ", "a"), "a"), "b"))\nNext',
    "a long number that is not one": 's = String(262144, "1") & "x"\nn = IsNumeric(s)\nn = s + 1',
    "390 recovered decoys": 'For i = 1000 To 1390\nDebug.Print String(16000, "x") & i\nNext',
}


@pytest.mark.parametrize("name", sorted(HEAVY))
def test_heavy_dead_code_is_bounded_in_time_and_memory(name: str) -> None:
    for text in (RUNS + sub(HEAVY[name]), sub(HEAVY[name], "document_open") + RUNS):
        tracemalloc.start()
        try:
            assert any(BUILT in s for s in built(text).strings)
            assert tracemalloc.get_traced_memory()[1] < 200 * 1024 * 1024
        finally:
            tracemalloc.stop()


def test_decoys_in_the_same_procedure_do_not_fill_the_room() -> None:
    for size in (10, 16_000):
        loop = f'For i = 1000 To 3000\nDebug.Print String({size}, "x") & i\nNext\n'
        found = built(RUNS.replace("Sub AutoOpen()\n", "Sub AutoOpen()\n" + loop))
        assert any(BUILT in s for s in found.strings) and found.truncated
        assert len(found.strings) <= 400 and sum(map(len, found.strings)) <= 400_000


def test_a_dead_copy_of_a_procedure_does_not_replace_the_real_one() -> None:
    dead = "#If 0 Then\nSub AutoOpen()\nExit Sub\nEnd Sub\n#End If\n"
    for text in (RUNS + dead, dead + RUNS):
        assert any(BUILT in s for s in built(text).strings)
        st = contentscan._State()  # noqa: SLF001
        vbaanalyze.analyze([text], st)
        assert st.counts["macro_autoexec_reaches_sink"] == 1


def test_a_module_on_one_line_is_not_searched_once_per_procedure() -> None:
    calls = ":".join(f"a{i}" for i in range(9000))
    subs = ":".join(f"Sub a{i}():End Sub" for i in range(9000))
    text = f'Sub AutoOpen():{calls}:Shell "cmd /c x":End Sub:{subs}'
    st = contentscan._State()  # noqa: SLF001
    quick(lambda: vbaanalyze.analyze([text], st))
    assert st.counts["macro_autoexec_reaches_sink"] == 1


def test_many_arrays_that_never_close_do_not_hide_the_macro() -> None:
    macro = 'Sub AutoOpen()\nShell "cmd /c x"\nEnd Sub\n' + sub("array(" * 48_000)
    st = contentscan._State()  # noqa: SLF001
    quick(lambda: vbaanalyze.analyze([macro], st))
    assert st.counts["macro_autoexec_reaches_sink"] == 1


def test_ordinary_arithmetic_is_unchanged() -> None:
    text = (
        "Sub AutoOpen()\nk = 7\nFor i = 1 To 5\n"
        's = s & Chr((Asc(Mid("jgnnq", i, 1)) - 2) Xor 0)\nNext\n'
        't = s & (2 ^ 10) & Hex(-1) & (7 Mod 4) & (7 \\ 2) & (1 / 4)\nz = t & "!"\nEnd Sub\n'
    )
    assert "hello1024FFFFFFFF330.25!" in built(text).strings
