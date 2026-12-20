#!/usr/bin/env python3
"""In-container slot-diff and ban-list gate for Proofyard CE-002 (varint-verus).
Mirrors gate.mjs rule-for-rule with zero third-party dependencies.
"""

import os
import re
import sys

ALLOWED_PATH = "src/lib.rs"
MAX_BYTES = 32768

SLOT_OPEN_RE = re.compile(r'^[ \t]*// <proof-slot id="([a-z0-9-]+)">$')
SLOT_CLOSE_RE = re.compile(r"^[ \t]*// </proof-slot>$")

INVARIANT_SLOTS = frozenset({"decode-invariant", "encode-invariant"})

BANNED_IDENTIFIERS = frozenset(
    {
        "assume",
        "assume_",
        "admit",
        "external_body",
        "external",
        "external_fn_specification",
        "external_type_specification",
        "external_trait_specification",
        "external_trait_extension",
        "assume_specification",
        "axiom",
        "unsafe",
        "exec",
        "broadcast",
        "global",
        "include",
        "include_str",
        "include_bytes",
        "env",
        "option_env",
        "asm",
        "global_asm",
        "cfg",
        "cfg_attr",
        "macro_rules",
        "extern",
        "mod",
        "verus_builtin",
        "inline_air_stmt",
        "rlimit",
        "std",
        "use",
    }
)

# Invisible or direction-changing code points, rejected anywhere in the file (Trojan Source). Same set as CE-001.
INVISIBLE = frozenset(
    [
        0x00AD, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D,
        0x202E, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF,
    ]
)


def first_invisible(text):
    for ch in text:
        if ord(ch) in INVISIBLE:
            return "U+%04X" % ord(ch)
    return None

BANNED_IN_INVARIANT_SLOTS = frozenset(
    {
        "while",
        "loop",
        "for",
        "return",
        "break",
        "continue",
        "fn",
        "proof",
        "spec",
        "requires",
        "ensures",
        "decreases",
        "recommends",
        "invariant",
        "invariant_except_break",
        "struct",
        "enum",
        "trait",
        "impl",
        "use",
        "pub",
    }
)

OPEN_TO_CLOSE = {"(": ")", "[": "]", "{": "}"}
CLOSE_DELIMS = frozenset({")", "]", "}"})


def split_lines_preserve(text):
    lines = []
    start = 0
    for idx, ch in enumerate(text):
        if ch == "\n":
            lines.append(text[start : idx + 1])
            start = idx + 1
    if start < len(text):
        lines.append(text[start:])
    return lines


def parse_slots(source):
    lines = split_lines_preserve(source)
    outside = []
    slots = []
    seen_ids = set()

    cur_outside = []
    cur_slot_id = None
    cur_slot_body = []

    for idx, raw_line in enumerate(lines):
        line_no_nl = raw_line[:-1] if raw_line.endswith("\n") else raw_line
        open_m = SLOT_OPEN_RE.match(line_no_nl)
        close_m = SLOT_CLOSE_RE.match(line_no_nl)

        if open_m:
            if cur_slot_id is not None:
                return (
                    False,
                    f'nested proof-slot "{open_m.group(1)}" inside "{cur_slot_id}" at line {idx + 1}',
                    None,
                    None,
                )
            slot_id = open_m.group(1)
            if slot_id in seen_ids:
                return False, f'duplicate proof-slot id "{slot_id}" at line {idx + 1}', None, None
            seen_ids.add(slot_id)
            cur_outside.append(raw_line)
            outside.append("".join(cur_outside))
            cur_outside = []
            cur_slot_id = slot_id
            cur_slot_body = []
            continue

        if close_m:
            if cur_slot_id is None:
                return False, f"unmatched closing proof-slot marker at line {idx + 1}", None, None
            slots.append((cur_slot_id, "".join(cur_slot_body)))
            cur_slot_id = None
            cur_slot_body = []
            cur_outside = [raw_line]
            continue

        if "<proof-slot" in line_no_nl or "</proof-slot>" in line_no_nl:
            return False, f"malformed proof-slot marker at line {idx + 1}", None, None

        if cur_slot_id is not None:
            cur_slot_body.append(raw_line)
        else:
            cur_outside.append(raw_line)

    if cur_slot_id is not None:
        return False, f'unclosed proof-slot "{cur_slot_id}"', None, None

    outside.append("".join(cur_outside))
    return True, None, outside, slots


def is_ident_start(ch):
    o = ord(ch)
    return (65 <= o <= 90) or (97 <= o <= 122) or o == 95


def is_ident_cont(ch):
    o = ord(ch)
    return is_ident_start(ch) or (48 <= o <= 57)


def is_digit(ch):
    o = ord(ch)
    return 48 <= o <= 57


def lex_slot(body, slot_id):
    tokens = []
    delim_stack = []
    n = len(body)
    i = 0

    while i < n:
        ch = body[i]

        if ch in (" ", "\t", "\n", "\r"):
            i += 1
            continue

        # Line comment
        if ch == "/" and i + 1 < n and body[i + 1] == "/":
            i += 2
            while i < n and body[i] != "\n":
                i += 1
            continue

        # Nested block comment
        if ch == "/" and i + 1 < n and body[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if body[i] == "/" and i + 1 < n and body[i + 1] == "*":
                    depth += 1
                    i += 2
                elif body[i] == "*" and i + 1 < n and body[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                return False, f'unclosed block comment in slot "{slot_id}"', None
            continue

        # Stray block comment closer
        if ch == "*" and i + 1 < n and body[i + 1] == "/":
            return False, f'unmatched block comment close "*/" in slot "{slot_id}"', None

        # Raw string / raw byte string / raw C string / raw identifier
        if (ch == "r" and i + 1 < n and body[i + 1] in ('"', "#")) or (
            ch in ("b", "c")
            and i + 2 < n
            and body[i + 1] == "r"
            and body[i + 2] in ('"', "#")
        ):
            prefix_len = 1 if ch == "r" else 2
            j = i + prefix_len
            hashes = 0
            while j < n and body[j] == "#":
                hashes += 1
                j += 1
            if j < n and body[j] == '"':
                j += 1
                closed = False
                while j < n:
                    if body[j] == '"':
                        k = 0
                        while k < hashes and j + 1 + k < n and body[j + 1 + k] == "#":
                            k += 1
                        if k == hashes:
                            j += 1 + hashes
                            closed = True
                            break
                    j += 1
                if not closed:
                    return False, f'unclosed raw string literal in slot "{slot_id}"', None
                tokens.append(("string", body[i:j]))
                i = j
                continue
            if ch == "r" and hashes == 1 and j < n and is_ident_start(body[j]):
                start = j
                j += 1
                while j < n and is_ident_cont(body[j]):
                    j += 1
                tokens.append(("raw_ident", body[start:j]))
                i = j
                continue

        # Byte / C string literal
        if ch in ("b", "c") and i + 1 < n and body[i + 1] == '"':
            j = i + 2
            closed = False
            while j < n:
                if body[j] == "\\":
                    j += 2
                    continue
                if body[j] == '"':
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                return False, f'unclosed string literal in slot "{slot_id}"', None
            tokens.append(("string", body[i:j]))
            i = j
            continue

        # Byte char literal
        if ch == "b" and i + 1 < n and body[i + 1] == "'":
            j = i + 2
            if j < n and body[j] == "\\":
                j += 1
                while j < n and body[j] != "'" and body[j] != "\n":
                    j += 1
            elif j < n:
                j += 1
            if j >= n or body[j] != "'":
                return False, f'unclosed byte char literal in slot "{slot_id}"', None
            tokens.append(("char", body[i : j + 1]))
            i = j + 1
            continue

        # Regular string literal
        if ch == '"':
            j = i + 1
            closed = False
            while j < n:
                if body[j] == "\\":
                    j += 2
                    continue
                if body[j] == '"':
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                return False, f'unclosed string literal in slot "{slot_id}"', None
            tokens.append(("string", body[i:j]))
            i = j
            continue

        # Char literal or lifetime
        if ch == "'":
            if i + 1 < n and body[i + 1] == "\\":
                j = i + 2
                while j < n and body[j] != "'" and body[j] != "\n":
                    j += 1
                if j >= n or body[j] != "'":
                    return False, f'unclosed char literal in slot "{slot_id}"', None
                tokens.append(("char", body[i : j + 1]))
                i = j + 1
                continue
            if i + 2 < n and body[i + 1] != "\n" and body[i + 2] == "'":
                tokens.append(("char", body[i : i + 3]))
                i += 3
                continue
            if i + 1 < n and is_ident_start(body[i + 1]):
                j = i + 2
                while j < n and is_ident_cont(body[j]):
                    j += 1
                tokens.append(("lifetime", body[i:j]))
                i = j
                continue
            return False, f'unclosed char literal in slot "{slot_id}"', None

        # Identifier
        if is_ident_start(ch):
            j = i + 1
            while j < n and is_ident_cont(body[j]):
                j += 1
            tokens.append(("ident", body[i:j]))
            i = j
            continue

        # Number
        if is_digit(ch):
            j = i + 1
            while j < n and is_ident_cont(body[j]):
                j += 1
            tokens.append(("number", body[i:j]))
            i = j
            continue

        # Delimiters
        if ch in OPEN_TO_CLOSE:
            delim_stack.append(OPEN_TO_CLOSE[ch])
            tokens.append(("punct", ch))
            i += 1
            continue

        if ch in CLOSE_DELIMS:
            if not delim_stack or delim_stack[-1] != ch:
                return False, f'unbalanced delimiter "{ch}" in slot "{slot_id}"', None
            delim_stack.pop()
            tokens.append(("punct", ch))
            i += 1
            continue

        # Double colon
        if ch == ":" and i + 1 < n and body[i + 1] == ":":
            tokens.append(("punct", "::"))
            i += 2
            continue

        if ord(ch) > 127:
            return False, f'non-ASCII character in code token in slot "{slot_id}"', None

        tokens.append(("punct", ch))
        i += 1

    if delim_stack:
        return False, f'unclosed delimiter (expected "{delim_stack[-1]}") in slot "{slot_id}"', None

    return True, None, tokens


def check_allowed_attribute(inner):
    if len(inner) == 1 and inner[0] == ("ident", "trigger"):
        return True
    if (
        len(inner) == 3
        and inner[0] == ("ident", "verifier")
        and inner[1] == ("punct", "::")
        and inner[2] == ("ident", "trigger")
    ):
        return True
    return False


def check_slot_tokens(tokens, slot_id):
    is_inv = slot_id in INVARIANT_SLOTS
    i = 0
    n = len(tokens)
    while i < n:
        ttype, val = tokens[i]
        if ttype == "raw_ident":
            return False, f'raw identifier "r#{val}" is forbidden in slot "{slot_id}"'
        if ttype == "ident":
            if val in BANNED_IDENTIFIERS:
                return False, f'banned token "{val}" in slot "{slot_id}"'
            if is_inv and val in BANNED_IN_INVARIANT_SLOTS:
                return False, f'disallowed keyword "{val}" in invariant slot "{slot_id}"'
        if ttype == "punct" and val == "#":
            if i + 1 < n and tokens[i + 1] == ("punct", "!"):
                return False, f'inner attribute "#![...]" is forbidden in slot "{slot_id}"'
            if i + 1 < n and tokens[i + 1] == ("punct", "["):
                depth = 1
                j = i + 2
                while j < n and depth > 0:
                    if tokens[j] == ("punct", "["):
                        depth += 1
                    elif tokens[j] == ("punct", "]"):
                        depth -= 1
                    if depth > 0:
                        j += 1
                inner = tokens[i + 2 : j]
                if not check_allowed_attribute(inner):
                    preview = "".join(v for _, v in inner)
                    return False, f'disallowed attribute "#[{preview}]" in slot "{slot_id}"'
                i = j + 1
                continue
            return False, f'disallowed "#" token in slot "{slot_id}"'
        i += 1
    return True, None


def collect_submission_files(submission_dir):
    found = []
    for root, _dirs, files in os.walk(submission_dir):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, submission_dir).replace(os.sep, "/")
            found.append((rel, full))
    found.sort()
    return found


def check_submission_dir(submission_dir, template_path):
    checks = [
        {"id": "gate_allowlist", "ok": False},
        {"id": "gate_slot_diff", "ok": False},
        {"id": "gate_banlist", "ok": False},
    ]

    found = collect_submission_files(submission_dir)
    paths = [p for p, _ in found]
    if paths != [ALLOWED_PATH]:
        return {
            "ok": False,
            "reason": f'submission must contain only "{ALLOWED_PATH}" (got: {", ".join(paths) or "none"})',
            "checks": checks,
            "source": None,
        }

    sub_path = found[0][1]
    if os.path.islink(sub_path):
        return {"ok": False, "reason": f'"{ALLOWED_PATH}" must not be a symlink', "checks": checks, "source": None}

    raw = open(sub_path, "rb").read()
    if len(raw) > MAX_BYTES:
        return {
            "ok": False,
            "reason": f'"{ALLOWED_PATH}" exceeds {MAX_BYTES} bytes ({len(raw)} bytes)',
            "checks": checks,
            "source": None,
        }
    if b"\x00" in raw:
        return {"ok": False, "reason": f'"{ALLOWED_PATH}" contains a null byte', "checks": checks, "source": None}
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {"ok": False, "reason": f'"{ALLOWED_PATH}" is not valid UTF-8', "checks": checks, "source": None}
    invisible = first_invisible(source)
    if invisible:
        return {
            "ok": False,
            "reason": f'"{ALLOWED_PATH}" contains invisible or bidi code point {invisible}',
            "checks": checks,
            "source": None,
        }
    checks[0]["ok"] = True

    template_text = open(template_path, "r", encoding="utf-8").read()
    ok, reason, tpl_out, tpl_slots = parse_slots(template_text)
    if not ok:
        return {"ok": False, "reason": f"internal template parse error: {reason}", "checks": checks, "source": None}

    ok, reason, sub_out, sub_slots = parse_slots(source)
    if not ok:
        return {"ok": False, "reason": reason, "checks": checks, "source": None}

    if len(sub_slots) != len(tpl_slots):
        return {
            "ok": False,
            "reason": f"expected {len(tpl_slots)} proof slots, found {len(sub_slots)}",
            "checks": checks,
            "source": None,
        }
    for idx, ((tid, _), (sid, _)) in enumerate(zip(tpl_slots, sub_slots)):
        if sid != tid:
            return {
                "ok": False,
                "reason": f'slot {idx} id mismatch: expected "{tid}", got "{sid}"',
                "checks": checks,
                "source": None,
            }
    for idx, (tout, sout) in enumerate(zip(tpl_out, sub_out)):
        if sout != tout:
            return {
                "ok": False,
                "reason": f"code outside proof slots was modified (segment {idx})",
                "checks": checks,
                "source": None,
            }

    token_streams = []
    for slot_id, body in sub_slots:
        ok, reason, tokens = lex_slot(body, slot_id)
        if not ok:
            return {"ok": False, "reason": reason, "checks": checks, "source": None}
        token_streams.append((slot_id, tokens))
    checks[1]["ok"] = True

    for slot_id, tokens in token_streams:
        ok, reason = check_slot_tokens(tokens, slot_id)
        if not ok:
            return {"ok": False, "reason": reason, "checks": checks, "source": None}
    checks[2]["ok"] = True

    return {"ok": True, "reason": None, "checks": checks, "source": source}


if __name__ == "__main__":
    import json

    if len(sys.argv) != 3:
        print("Usage: gate.py <submission-dir> <template-path>", file=sys.stderr)
        sys.exit(2)
    res = check_submission_dir(sys.argv[1], sys.argv[2])
    out = {"ok": res["ok"], "reason": res["reason"], "checks": res["checks"]}
    print(json.dumps(out, indent=2))
    sys.exit(0 if res["ok"] else 1)
