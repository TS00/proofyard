"""CE-003 static gate for the verifier image. Same rules as ../gate.mjs (kept in sync by test/gate-parity.mjs)."""
import re

ALLOWED_PATH = "der.c"
MAX_BYTES = 8192
ALLOWED_INCLUDES = ["<stdint.h>", "<stddef.h>", "<string.h>", '"der.h"']

INCLUDE_LINE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*(<stdint\.h>|<stddef\.h>|<string\.h>|"der\.h")[ \t]*\Z')
DIRECTIVE_NAME = re.compile(r"^[ \t]*#[ \t]*([A-Za-z_][A-Za-z0-9_]*)")

BANNED_SUBSTRINGS = ["__CPROVER", "__VERIFIER", "__attribute", "__extension", "__builtin_", "_Pragma", "[["]
BANNED_WORDS = [
    "extern", "asm", "__asm", "__asm__", "abort", "exit", "_exit", "_Exit", "quick_exit", "longjmp", "setjmp", "main",
]

WORD_CHAR = re.compile(r"[A-Za-z0-9_]")
SPLICE = re.compile(r"\\[ \t\r]*(\n|\Z)")
UCN = re.compile(r"\\[uU][0-9A-Fa-f]")
TRIGRAPH = re.compile(r"\?\?[=/'()!<>-]")
DIGRAPH = re.compile(r"<:|:>|<%|%>|%:")


def _has_word(text, word):
    start = 0
    while True:
        i = text.find(word, start)
        if i < 0:
            return False
        before = "" if i == 0 else text[i - 1]
        after = "" if i + len(word) >= len(text) else text[i + len(word)]
        if not WORD_CHAR.fullmatch(before or " ") and not WORD_CHAR.fullmatch(after or " "):
            return True
        start = i + 1


def _line_of(text, index):
    return text.count("\n", 0, index) + 1


def check_submission(files):
    """files: {path: bytes}. Returns {"ok", "reason", "checks": [{"id", "ok"}]}."""
    results = []

    def add(cid, ok, message=""):
        results.append((cid, bool(ok), None if ok else message))

    def finish():
        failed = next((r for r in results if not r[1]), None)
        return {
            "ok": failed is None,
            "reason": failed[2] if failed else None,
            "checks": [{"id": r[0], "ok": r[1]} for r in results],
        }

    paths = list(files.keys())
    path_ok = len(paths) == 1 and paths[0] == ALLOWED_PATH
    add("path_allowlist", path_ok, "" if path_ok else f"only {ALLOWED_PATH} may be submitted (got {len(paths)} file(s))")
    if not path_ok:
        return finish()

    data = files[ALLOWED_PATH]
    size_ok = 1 <= len(data) <= MAX_BYTES
    add("size", size_ok, f"{ALLOWED_PATH} must be 1..{MAX_BYTES} bytes")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        text = None
    utf8_ok = text is not None and not data.startswith(b"\xef\xbb\xbf")
    add("utf8", utf8_ok, f"{ALLOWED_PATH} must be valid UTF-8 without a byte order mark")
    if not utf8_ok:
        return finish()

    add("no_nul", b"\x00" not in data, "NUL byte found")

    control = ""
    for i, c in enumerate(data):
        if c in (0x0A, 0x09):
            continue
        if c == 0x0D:
            if i + 1 < len(data) and data[i + 1] == 0x0A:
                continue
            control = f"bare carriage return at byte {i}"
            break
        if c < 0x20 or c == 0x7F:
            control = f"control character 0x{c:02x} at byte {i}"
            break
    add("control_chars", control == "", control)

    splice = SPLICE.search(text)
    ucn = UCN.search(text)
    if splice:
        msg = f"backslash-newline at line {_line_of(text, splice.start())}"
    elif ucn:
        msg = f"universal character name at line {_line_of(text, ucn.start())}"
    else:
        msg = ""
    add("line_splice", not splice and not ucn, msg)

    tri = TRIGRAPH.search(text)
    di = DIGRAPH.search(text)
    if tri:
        msg = f"trigraph at line {_line_of(text, tri.start())}"
    elif di:
        msg = f'digraph "{di.group(0)}" at line {_line_of(text, di.start())}'
    else:
        msg = ""
    add("trigraph_digraph", not tri and not di, msg)

    dir_msg = ""
    for n, line in enumerate(text.split("\n")):
        if line.endswith("\r"):
            line = line[:-1]
        if "#" not in line:
            continue
        if INCLUDE_LINE.match(line):
            continue
        m = DIRECTIVE_NAME.match(line)
        if m:
            dir_msg = f"banned directive #{m.group(1)} at line {n + 1} (only #include {' '.join(ALLOWED_INCLUDES)} is allowed)"
        else:
            dir_msg = f"character '#' at line {n + 1} outside an allowed #include"
        break
    add("directives", dir_msg == "", dir_msg)

    tok = ""
    for s in BANNED_SUBSTRINGS:
        if s in text:
            tok = f"banned token {s}"
            break
    if not tok:
        for w in BANNED_WORDS:
            if _has_word(text, w):
                tok = f"banned identifier {w}"
                break
    add("banned_tokens", tok == "", tok)

    return finish()
