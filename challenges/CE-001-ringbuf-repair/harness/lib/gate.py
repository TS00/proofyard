"""CE-001 ringbuf-repair static gate, Python port of ../../gate.mjs for the verifier image.

The image has python3 but no node. Keep this file line-for-line equivalent to gate.mjs;
test/gate.test.mjs runs both on every fixture and fails on any difference.

    python3 gate.py <submission-dir>   prints the result as JSON; exit 0 ok, 1 rejected, 2 usage
"""

import json
import os
import re
import stat
import sys

ALLOWED_FILES = {"src/lib.rs": 16384}

BANNED_IDENTS = frozenset([
    "kani", "cfg", "cfg_attr", "include", "include_str", "include_bytes", "env", "option_env",
    "asm", "global_asm", "naked_asm", "llvm_asm", "extern", "std", "alloc", "proc_macro",
    "macro_rules", "no_mangle", "export_name", "link", "link_name", "link_section",
    "global_allocator", "panic_handler", "concat_idents", "trace_macros", "log_syntax",
    "static", "thread_local",
])

INNER_ATTRS = ("no_std", "allow", "warn", "deny", "forbid", "expect", "doc")

OUTER_ATTRS = (
    "inline", "must_use", "derive", "allow", "warn", "deny", "forbid", "expect", "doc", "cold",
    "track_caller", "repr", "non_exhaustive",
)

INVISIBLE = frozenset([
    0x00AD, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D,
    0x202E, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF,
])

CHAR_ESCAPE_RE = re.compile(r"\\(?:[nrt\\0'\"]|x[0-7][0-9a-fA-F]|u\{[0-9a-fA-F_]{1,8}\})'")
BYTE_ESCAPE_RE = re.compile(r"\\(?:[nrt\\0'\"]|x[0-9a-fA-F]{2})'")

NUMBER_RE = re.compile(
    r"(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:[eE][+-]?[0-9_]*[0-9][0-9_]*)?)"
    r"(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64)?\Z"
)
EXP_PREFIX_RE = re.compile(r"[0-9][0-9_]*(\.[0-9_]+)?[eE]\Z")

PUNCT = frozenset("+-*/%^!&|=<>@.,;:#?$()[]{}")

CHECK_IDS = ("paths", "size", "encoding", "lexer", "tokens", "attributes", "no_std")


class GateError(Exception):
    def __init__(self, check, message):
        super().__init__(message)
        self.check = check
        self.message = message


def is_id_start(c):
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or c == "_"


def is_id_continue(c):
    return is_id_start(c) or ("0" <= c <= "9")


def is_digit(c):
    return "0" <= c <= "9"


def _hex(cp):
    return "U+%04X" % cp


def lex(src):
    """Lexes Rust source into tokens (kind, text, line). Raises GateError('lexer' | 'encoding')."""
    cps = src
    n = len(cps)
    toks = []
    st = {"i": 0, "line": 1}

    def at(k):
        return cps[k] if k < n else ""

    def fail(msg):
        raise GateError("lexer", "%s (line %d)" % (msg, st["line"]))

    def advance(k):
        for _ in range(k):
            if st["i"] >= n:
                break
            if cps[st["i"]] == "\n":
                st["line"] += 1
            st["i"] += 1

    for ch in cps:
        cp = ord(ch)
        if cp == 0:
            raise GateError("encoding", "NUL byte")
        if cp in INVISIBLE:
            raise GateError("encoding", "invisible or bidi code point %s" % _hex(cp))
        if (cp < 0x20 and cp not in (0x09, 0x0A, 0x0D)) or cp == 0x7F or (0x80 <= cp <= 0x9F):
            raise GateError("encoding", "control character %s" % _hex(cp))
    if at(0) == "#" and at(1) == "!" and at(2) != "[":
        fail("shebang lines are not allowed")

    def quoted(start_line):
        advance(1)
        while st["i"] < n:
            c = cps[st["i"]]
            if c == '"':
                advance(1)
                return
            if c == "\\" and (at(st["i"] + 1) == "\\" or at(st["i"] + 1) == '"'):
                advance(2)
            else:
                advance(1)
        st["line"] = start_line
        fail("unterminated string literal")

    def raw(start_line):
        hashes = 0
        while at(st["i"]) == "#":
            hashes += 1
            advance(1)
        if at(st["i"]) != '"':
            fail("malformed raw string literal")
        if hashes > 255:
            fail("too many `#` in raw string literal")
        advance(1)
        while st["i"] < n:
            if cps[st["i"]] == '"':
                k = 0
                while k < hashes and at(st["i"] + 1 + k) == "#":
                    k += 1
                if k == hashes:
                    advance(1 + hashes)
                    return
            advance(1)
        st["line"] = start_line
        fail("unterminated raw string literal")

    def single_quoted(is_byte):
        i = st["i"]
        if at(i + 1) == "'" and at(i) != "\\":
            advance(2)
            return
        m = (BYTE_ESCAPE_RE if is_byte else CHAR_ESCAPE_RE).match(cps[i:i + 16])
        if not m:
            fail("malformed character literal")
        advance(len(m.group(0)))

    while st["i"] < n:
        i = st["i"]
        c = cps[i]
        start_line = st["line"]
        if c in (" ", "\t", "\n", "\r"):
            advance(1)
            continue
        if c == "/" and at(i + 1) == "/":
            while st["i"] < n and cps[st["i"]] != "\n":
                advance(1)
            continue
        if c == "/" and at(i + 1) == "*":
            advance(2)
            depth = 1
            while st["i"] < n:
                d = cps[st["i"]]
                advance(1)
                if d == "/" and at(st["i"]) == "*":
                    advance(1)
                    depth += 1
                elif d == "*" and at(st["i"]) == "/":
                    advance(1)
                    depth -= 1
                    if depth == 0:
                        break
            if depth != 0:
                st["line"] = start_line
                fail("unterminated block comment")
            continue
        if ord(c) > 0x7F:
            fail("non-ASCII character %s outside a comment or literal" % _hex(ord(c)))
        if is_id_start(c):
            j = i
            while j < n and is_id_continue(cps[j]):
                j += 1
            word = cps[i:j]
            nxt = at(j)
            if word in ("r", "br", "cr") and nxt in ('"', "#"):
                if word == "r" and nxt == "#" and is_id_start(at(j + 1)):
                    fail("raw identifiers are not allowed")
                advance(j - i)
                raw(start_line)
                toks.append(("literal", "raw-string", start_line))
                continue
            if word in ("b", "c") and nxt == '"':
                advance(j - i)
                quoted(start_line)
                toks.append(("literal", "string", start_line))
                continue
            if word == "b" and nxt == "'":
                advance(j - i + 1)
                single_quoted(True)
                toks.append(("literal", "byte", start_line))
                continue
            if nxt in ('"', "'", "#"):
                fail("reserved prefix `%s%s`" % (word, nxt))
            advance(j - i)
            toks.append(("ident", word, start_line))
            continue
        if is_digit(c):
            j = i
            while j < n and is_id_continue(cps[j]):
                j += 1
            if at(j) == "." and is_digit(at(j + 1)):
                j += 1
                while j < n and is_id_continue(cps[j]):
                    j += 1
            if at(j) in ("+", "-") and at(j) != "" and EXP_PREFIX_RE.match(cps[i:j]):
                j += 1
                while j < n and is_id_continue(cps[j]):
                    j += 1
            text = cps[i:j]
            if not NUMBER_RE.match(text):
                fail("malformed number literal `%s`" % text[:32])
            advance(j - i)
            toks.append(("number", text, start_line))
            continue
        if c == '"':
            quoted(start_line)
            toks.append(("literal", "string", start_line))
            continue
        if c == "'":
            f = at(i + 1)
            if at(i + 2) != "'" and (is_id_start(f) or is_digit(f)):
                if f == "r" and at(i + 2) == "#":
                    fail("raw lifetimes are not allowed")
                j = i + 1
                while j < n and is_id_continue(cps[j]):
                    j += 1
                if at(j) == "'":
                    advance(j - i + 1)
                    toks.append(("literal", "char", start_line))
                else:
                    name = cps[i + 1:j]
                    if is_digit(name[0]):
                        fail("lifetimes cannot start with a digit")
                    advance(j - i)
                    toks.append(("lifetime", name, start_line))
                continue
            advance(1)
            single_quoted(False)
            toks.append(("literal", "char", start_line))
            continue
        if c in PUNCT:
            advance(1)
            toks.append(("punct", c, start_line))
            continue
        fail("unexpected character `%s`" % c)
    return toks


def count_unsafe(toks):
    """Counts `unsafe` keywords: blocks, plus `unsafe fn`, `unsafe impl` and `unsafe trait`."""
    return sum(1 for t in toks if t[0] == "ident" and t[1] == "unsafe")


def check_tokens(toks):
    for kind, text, line in toks:
        if kind == "ident" and text in BANNED_IDENTS:
            raise GateError("tokens", "forbidden token `%s` (line %d)" % (text, line))


def is_punct(toks, k, p):
    return k < len(toks) and toks[k][0] == "punct" and toks[k][1] == p


def leading_no_std(toks):
    k = 0
    while is_punct(toks, k, "#") and is_punct(toks, k + 1, "!") and is_punct(toks, k + 2, "["):
        if k + 3 < len(toks) and toks[k + 3][0] == "ident" and toks[k + 3][1] == "no_std" and is_punct(toks, k + 4, "]"):
            return True
        depth = 0
        j = k + 2
        while j < len(toks):
            if is_punct(toks, j, "["):
                depth += 1
            elif is_punct(toks, j, "]"):
                depth -= 1
                if depth == 0:
                    break
            j += 1
        k = j + 1
    return False


def check_attributes(toks):
    for k, t in enumerate(toks):
        if t[0] != "punct" or t[1] != "#":
            continue
        j = k + 1
        inner = is_punct(toks, j, "!")
        if inner:
            j += 1
        if not is_punct(toks, j, "["):
            raise GateError("attributes", "`#` outside an attribute (line %d)" % t[2])
        if j + 1 >= len(toks) or toks[j + 1][0] != "ident":
            raise GateError("attributes", "malformed attribute (line %d)" % t[2])
        name = toks[j + 1][1]
        if is_punct(toks, j + 2, ":"):
            raise GateError("attributes", "path attributes are not allowed: `%s::` (line %d)" % (name, t[2]))
        allowed = INNER_ATTRS if inner else OUTER_ATTRS
        if name not in allowed:
            raise GateError("attributes", "attribute `#%s[%s]` is not allowed (line %d)" % ("!" if inner else "", name, t[2]))
    if not leading_no_std(toks):
        raise GateError("no_std", "the crate must start with `#![no_std]` (after comments and other crate attributes)")


def utf8_decode(value):
    if isinstance(value, str):
        try:
            b = value.encode("utf-8")
        except UnicodeEncodeError:
            raise GateError("encoding", "invalid UTF-16 surrogate")
        return value, len(b)
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("utf-8"), len(value)
        except UnicodeDecodeError:
            raise GateError("encoding", "invalid UTF-8")
    raise GateError("encoding", "file content must be a string or bytes")


def _js_string(s):
    return json.dumps(s, ensure_ascii=False)


def check_submission(files):
    """Checks {path: str | bytes}. Returns {ok, reason, checks, unsafe_blocks}; never raises GateError."""
    status = {cid: None for cid in CHECK_IDS}

    def result(reason):
        return {
            "ok": reason is None,
            "reason": reason,
            "checks": [{"id": cid, "ok": status[cid]} for cid in CHECK_IDS if status[cid] is not None],
            "unsafe_blocks": None,
        }

    try:
        if not isinstance(files, dict):
            raise GateError("paths", "files must be an object of path to content")
        paths = list(files.keys())
        for p in paths:
            if p not in ALLOWED_FILES:
                raise GateError("paths", "path not allowed: %s" % _js_string(p)[:80])
        for p in ALLOWED_FILES:
            if p not in paths:
                raise GateError("paths", "missing required file %s" % p)
        status["paths"] = True
        decoded = {}
        for p in paths:
            text, nbytes = utf8_decode(files[p])
            if nbytes > ALLOWED_FILES[p]:
                status["size"] = False
                raise GateError("size", "%s is %d bytes; the limit is %d" % (p, nbytes, ALLOWED_FILES[p]))
            decoded[p] = text
        status["size"] = True
        try:
            toks = lex(decoded["src/lib.rs"])
        except GateError as e:
            if e.check == "lexer":
                status["encoding"] = True
            raise
        status["encoding"] = True
        status["lexer"] = True
        check_tokens(toks)
        status["tokens"] = True
        try:
            check_attributes(toks)
        except GateError as e:
            if e.check == "no_std":
                status["attributes"] = True
            raise
        status["attributes"] = True
        status["no_std"] = True
        r = result(None)
        r["unsafe_blocks"] = count_unsafe(toks)
        return r
    except GateError as e:
        status[e.check] = False
        return result(e.message[:256])


def read_submission_dir(root):
    files = {}

    def walk(absdir, rel):
        for name in sorted(os.listdir(absdir)):
            p = os.path.join(absdir, name)
            r = rel + "/" + name if rel else name
            s = os.lstat(p)
            if stat.S_ISLNK(s.st_mode):
                raise GateError("paths", "symlink not allowed: %s" % r)
            if stat.S_ISDIR(s.st_mode):
                walk(p, r)
            elif stat.S_ISREG(s.st_mode):
                if s.st_size > 1 << 20:
                    raise GateError("size", "%s is larger than 1 MiB" % r)
                with open(p, "rb") as fh:
                    files[r] = fh.read()
            else:
                raise GateError("paths", "special file not allowed: %s" % r)

    walk(root, "")
    return files


def check_submission_dir(root):
    try:
        return check_submission(read_submission_dir(root))
    except GateError as e:
        return {"ok": False, "reason": e.message[:256], "checks": [{"id": e.check, "ok": False}], "unsafe_blocks": None}


def main(argv):
    if len(argv) == 2 and argv[1] == "--batch":
        # Test hook: stdin is a JSON array of {path: base64} objects; prints one result per line.
        import base64
        for files in json.load(sys.stdin):
            decoded = {p: base64.b64decode(v) for p, v in files.items()}
            sys.stdout.write(json.dumps(check_submission(decoded), ensure_ascii=False, separators=(",", ":")) + "\n")
        return 0
    if len(argv) != 2:
        sys.stderr.write("usage: python3 gate.py <submission-dir>\n")
        return 2
    r = check_submission_dir(argv[1])
    sys.stdout.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
