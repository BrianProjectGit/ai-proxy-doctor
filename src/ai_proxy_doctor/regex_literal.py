"""Regex literal grammar per kernel engine (v0.71.0).

Kernel-measured with placeholder configs against sing-box 1.14.10
``check``, Xray 26.11.9 ``run -test`` and mihomo 1.19.35 ``-t``.
sing-box and Xray compile rule patterns with Go RE2; mihomo
compiles DOMAIN-REGEX / PROCESS-*-REGEX with a .NET-style engine
(regexp2). Neither dialect is Python ``re``, and using ``re`` as
the validator diverged in both directions:

- RE2 rejects lookahead/lookbehind, backreferences, atomic
  groups, comments, possessive quantifiers, ``(?x)``, ``\\Z``,
  ``\\u``, unknown POSIX classes (``[[:foo:]]``) and repeat
  bounds over 1000 -- all of which Python accepts, so configs
  that refuse to start passed the audit.
- RE2 accepts ``\\Q...\\E``, ``\\p{...}``/``\\pL``, ``(?<name>)``
  (numeric names and duplicates included), ``(?U)``, ``(?i-m)``,
  ``\\z`` and ``\\x{...}`` -- all of which Python rejects, so
  valid configs were reported as errors.
- mihomo's engine accepts lookahead, backreferences, atomic
  groups, ``(?'name')``, ``(?x)``, ``\\Z``, ``\\G``, ``\\e``,
  ``\\uXXXX`` and ``\\p{...}``, but rejects ``\\Q``, the
  ``(?P<name>)`` spelling and possessive quantifiers.

The validator scans the pattern once, rejects constructs the
target engine rejects, rewrites engine-only constructs into a
Python-compilable equivalent (compile-only; matching semantics
are not preserved), and lets Python's compiler catch the shared
grammar (unbalanced groups/classes, bad ranges, ...). Unknown
long ``\\p{Name}`` names are accepted on shape only: the full
Unicode script/property table is not embedded, so an unknown
script name is a missed report, never a false positive.
"""

from __future__ import annotations

import re
import string
import warnings

from .determinism import is_ascii_digits

_POSIX = {
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph",
    "lower", "print", "punct", "space", "upper", "word", "xdigit",
}
# Unicode general categories (complete one/two-letter set).
_CATEGORIES = {
    "C", "Cc", "Cf", "Cn", "Co", "Cs", "L", "Ll", "Lm", "Lo", "Lt",
    "Lu", "M", "Mc", "Me", "Mn", "N", "Nd", "Nl", "No", "P", "Pc",
    "Pd", "Pe", "Pf", "Pi", "Po", "Ps", "S", "Sc", "Sk", "Sm", "So",
    "Z", "Zl", "Zp", "Zs",
}
_RE2_FLAGS = set("imsU")
_REGEXP2_FLAGS = set("imsnxU")
# Escape letters valid outside a character class, per dialect.
_RE2_ESCAPES = set("aftnrvdDsSwWbBAz")
_REGEXP2_ESCAPES = set("aftnrvdDsSwWbBAzZGe")
# Escape letters valid inside a character class. RE2 rejects
# [\b] and [\A]/[\z]; the .NET-style engine accepts [\b]/[\e].
_RE2_CLASS_ESCAPES = set("aftnrvdDsSwW")
_REGEXP2_CLASS_ESCAPES = set("aftnrvdDsSwWbe")
_QUANTIFIER_RE = re.compile(r"\{([0-9]*)(?:,([0-9]*))?\}")


class _Reject(Exception):
    pass


def regex_error(pattern: str, dialect: str) -> str | None:
    """Return why the target engine rejects *pattern*, or None.

    *dialect* is ``"re2"`` (sing-box, Xray) or ``"regexp2"``
    (mihomo). Non-string input returns None (type checks own it).
    """
    if not isinstance(pattern, str):
        return None
    try:
        translated = _translate(pattern, dialect)
    except _Reject as exc:
        return str(exc)
    except Exception:  # noqa: BLE001 - never crash on hostile input
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            re.compile(translated)
    except Exception as exc:  # noqa: BLE001 - re.error and friends
        # Message wording/positions drift across
        # Python versions; keep the verdict text stable.
        return "the pattern does not compile"
    return None


def _translate(pattern: str, dialect: str) -> str:
    re2 = dialect == "re2"
    out: list[str] = []
    i, n = 0, len(pattern)
    in_class = False
    class_pos = 0  # chars consumed since '[' (for '[]' literal)
    # x-mode (regexp2 only) per group frame; frame 0 is top level.
    x_stack = [False]
    group_count = 0
    defined: dict[str, str] = {}  # name -> translated group name
    # Quantifier state: 0 = atom expected/just saw atom is separate;
    # "atom" quantifiable, "quant" just quantified, "lazy" lazy mark
    # consumed, "none" nothing quantifiable (start, '(', '|').
    state = "none"

    def emit(text: str, new_state: str = "atom") -> None:
        nonlocal state
        out.append(text)
        state = new_state

    while i < n:
        ch = pattern[i]
        if in_class:
            if ch == "]" and class_pos > 0:
                in_class = False
                emit("]")
                i += 1
                continue
            if ch == "[" and pattern.startswith("[:", i):
                end = pattern.find(":]", i + 2)
                if end != -1:
                    name = pattern[i + 2:end]
                    negated = name.startswith("^")
                    bare = name[1:] if negated else name
                    if re2:
                        if bare not in _POSIX:
                            raise _Reject(
                                f"unknown POSIX class [:{name}:]")
                        # Placeholder char: [[:alpha:]-z] loads,
                        # [a-[:alpha:]] rejects, as measured.
                        out.append("\\x00")
                    else:
                        # Nested-set reading; a range keeps both
                        # measured directions loadable.
                        out.append("a-z")
                    class_pos += 1
                    i = end + 2
                    continue
            if ch == "\\":
                text, i = _escape(pattern, i, re2, in_class=True,
                                  defined=defined,
                                  group_count=group_count)
                out.append(text)
                class_pos += 1
                continue
            out.append(ch)
            class_pos += 1
            i += 1
            continue

        # Outside a character class.
        if x_stack[-1] and ch in " \t\n\r\f\v":
            i += 1
            continue
        if x_stack[-1] and ch == "#":
            while i < n and pattern[i] != "\n":
                i += 1
            continue
        if ch == "\\":
            text, i = _escape(pattern, i, re2, in_class=False,
                              defined=defined,
                              group_count=group_count)
            emit(text)
            continue
        if ch == "[":
            in_class = True
            class_pos = 0
            out.append("[")
            i += 1
            if i < n and pattern[i] == "^":
                out.append("^")
                i += 1
            state = "none"
            continue
        if ch == "(":
            i, group_count = _group(
                pattern, i, re2, out, x_stack, defined, group_count)
            state = "none"
            continue
        if ch == ")":
            if len(x_stack) > 1:
                x_stack.pop()
            emit(")")
            i += 1
            continue
        if ch == "|":
            emit("|", "none")
            i += 1
            continue
        if ch in "*+?":
            if state == "quant" and ch == "?":
                emit("?", "lazy")
            elif state in ("quant", "lazy"):
                # Possessive (a++) and doubled quantifiers reject
                # in both engines; Python accepts possessive.
                raise _Reject(
                    "possessive/doubled quantifiers are not "
                    "supported by this engine")
            else:
                emit(ch, "quant")
            i += 1
            continue
        if ch == "{":
            match = _QUANTIFIER_RE.match(pattern, i)
            if match and (match.group(1) or match.group(2)):
                if state in ("quant", "lazy"):
                    raise _Reject("doubled quantifiers are not "
                                  "supported by this engine")
                lo, hi = match.group(1), match.group(2)
                if re2:
                    for bound in (lo, hi):
                        if bound and int(bound) > 1000:
                            raise _Reject(
                                "repeat bound over 1000 (RE2 limit)")
                emit(match.group(0), "quant")
                i = match.end()
                continue
            emit(ch)
            i += 1
            continue
        emit(ch)
        i += 1
    return "".join(out)


def _group(pattern, i, re2, out, x_stack, defined, group_count):
    """Handle '(' at i; return (next_i, group_count)."""
    n = len(pattern)
    rest = pattern[i:]
    if not rest.startswith("(?"):
        group_count += 1
        x_stack.append(x_stack[-1])
        out.append("(")
        return i + 1, group_count
    # (?...) constructs.
    for prefix, label in (("(?=", "lookahead"), ("(?!", "lookahead"),
                          ("(?<=", "lookbehind"),
                          ("(?<!", "lookbehind"),
                          ("(?>", "atomic group")):
        if rest.startswith(prefix):
            if re2:
                raise _Reject(f"{label} is not supported by RE2")
            x_stack.append(x_stack[-1])
            out.append("(?:")
            return i + len(prefix), group_count
    if rest.startswith("(?#"):
        if re2:
            raise _Reject("regex comments are not supported by RE2")
        end = pattern.find(")", i + 3)
        if end == -1:
            raise _Reject("unterminated regex comment")
        return end + 1, group_count
    if rest.startswith("(?:"):
        x_stack.append(x_stack[-1])
        out.append("(?:")
        return i + 3, group_count
    # Named groups: (?P<name> (?<name> (?'name'
    name = None
    advance = 0
    if rest.startswith("(?P<"):
        if not re2:
            raise _Reject("(?P<name>) is not supported by this "
                          "engine; use (?<name>)")
        end = pattern.find(">", i + 4)
        if end == -1:
            raise _Reject("unterminated group name")
        name, advance = pattern[i + 4:end], end + 1
    elif rest.startswith("(?P=") or rest.startswith("(?P"):
        raise _Reject("(?P=...) backreferences are not supported "
                      "by this engine")
    elif rest.startswith("(?<"):
        end = pattern.find(">", i + 3)
        if end == -1:
            raise _Reject("unterminated group name")
        name, advance = pattern[i + 3:end], end + 1
    elif rest.startswith("(?'"):
        if re2:
            raise _Reject("(?'name') is not supported by RE2")
        end = pattern.find("'", i + 3)
        if end == -1:
            raise _Reject("unterminated group name")
        name, advance = pattern[i + 3:end], end + 1
    if name is not None:
        group_count += 1
        translated = f"g{group_count}"
        if re2:
            if not re.fullmatch(r"[A-Za-z0-9_]+", name):
                raise _Reject(f"invalid group name {name!r}")
            defined[name] = translated
        else:
            # Balancing groups (?<new-old>): the subtracted name
            # must already exist (a numeric part is a group ref).
            if "-" in name:
                new, _, old = name.partition("-")
                if not new or not old:
                    raise _Reject(f"invalid group name {name!r}")
                if not is_ascii_digits(old) and old not in defined:
                    raise _Reject(
                        f"balancing group references undefined "
                        f"group {old!r}")
                defined[new] = translated
            else:
                if not name:
                    raise _Reject("empty group name")
                defined[name] = translated
        x_stack.append(x_stack[-1])
        out.append(f"(?P<{translated}>")
        return advance, group_count
    # Flag groups: (?flags) (?flags:...) (?flags-flags:...)
    match = re.match(r"\(\?([A-Za-z]*)(?:-([A-Za-z]*))?([:)])", rest)
    if match:
        plus, minus, closer = match.groups()
        allowed = _RE2_FLAGS if re2 else _REGEXP2_FLAGS
        for flag in (plus or "") + (minus or ""):
            if flag not in allowed:
                raise _Reject(
                    f"flag (?{flag}) is not supported by this "
                    "engine")
        # x-mode is tracked by the scanner (regexp2 only).
        x_now = x_stack[-1]
        if "x" in (plus or ""):
            x_now = True
        if "x" in (minus or ""):
            x_now = False
        keep = "".join(f for f in (plus or "") if f in "ims")
        drop = "".join(f for f in (minus or "") if f in "ims")
        if closer == ":":
            x_stack.append(x_now)
            if keep or drop:
                spec = keep + (f"-{drop}" if drop else "")
                out.append(f"(?{spec}:")
            else:
                out.append("(?:")
        else:
            x_stack[-1] = x_now
            # Global flags are dropped for the compile check;
            # they do not affect parse validity (x handled above).
        return i + match.end(), group_count
    raise _Reject("unsupported (?...) construct for this engine")


def _escape(pattern, i, re2, in_class, defined, group_count):
    """Handle a backslash escape at i; return (text, next_i)."""
    n = len(pattern)
    if i + 1 >= n:
        raise _Reject("trailing backslash")
    ch = pattern[i + 1]
    if ch == "Q":
        if not re2 or in_class:
            raise _Reject("\\Q is not supported by this engine")
        end = pattern.find("\\E", i + 2)
        literal = pattern[i + 2:] if end == -1 else pattern[i + 2:end]
        return re.escape(literal), (n if end == -1 else end + 2)
    if ch in "pP":
        return _unicode_class(pattern, i, re2, in_class)
    if ch == "x":
        if pattern.startswith("{", i + 2):
            end = pattern.find("}", i + 3)
            if end == -1:
                raise _Reject("unterminated \\x{...}")
            digits = pattern[i + 3:end]
            if not digits or not all(
                    c in string.hexdigits for c in digits):
                raise _Reject("invalid \\x{...} escape")
            value = int(digits, 16)
            if value > 0x10FFFF:
                raise _Reject("\\x{...} value out of range")
            return re.escape(chr(value)), end + 1
        digits = pattern[i + 2:i + 4]
        if len(digits) != 2 or not all(
                c in string.hexdigits for c in digits):
            raise _Reject("\\x needs exactly two hex digits")
        return pattern[i:i + 4], i + 4
    if ch == "u":
        if re2:
            raise _Reject("\\u is not supported by RE2")
        digits = pattern[i + 2:i + 6]
        if len(digits) != 4 or not all(
                c in string.hexdigits for c in digits):
            raise _Reject("\\u needs exactly four hex digits")
        return pattern[i:i + 6], i + 6
    if ch == "k" and not re2 and not in_class:
        # \k<name> / \k'name' backreference.
        if i + 2 < n and pattern[i + 2] in "<'":
            closer = ">" if pattern[i + 2] == "<" else "'"
            end = pattern.find(closer, i + 3)
            if end == -1:
                raise _Reject("unterminated \\k backreference")
            name = pattern[i + 3:end]
            if name not in defined:
                raise _Reject(
                    f"backreference to undefined group {name!r}")
            return f"(?P={defined[name]})", end + 1
        raise _Reject("invalid \\k escape")
    if ch == "c" and not re2:
        if i + 2 >= n:
            raise _Reject("\\c needs a following character")
        return re.escape(chr(ord(pattern[i + 2].upper()) & 0x1F)), i + 3
    if is_ascii_digits(ch):
        return _digit_escape(pattern, i, re2, in_class, group_count)
    if ch.isascii() and ch.isalpha():
        valid = ((_RE2_CLASS_ESCAPES if in_class else _RE2_ESCAPES)
                 if re2 else
                 (_REGEXP2_CLASS_ESCAPES if in_class
                  else _REGEXP2_ESCAPES))
        if ch not in valid:
            raise _Reject(f"\\{ch} is not supported by this engine")
        if ch == "z":
            return "\\Z", i + 2
        if ch == "G":
            return "\\A", i + 2
        if ch == "e":
            return "\\x1b", i + 2
        if ch == "b" and in_class:
            return "\\x08", i + 2
        if in_class and ch in "dDsSwW":
            # Placeholder keeps measured range directions:
            # [\d-a] loads, [a-\d] rejects.
            return "\\x00", i + 2
        return pattern[i:i + 2], i + 2
    # Escaped punctuation / symbols / non-ASCII.
    if not re2 and (ch == " " or ch == "_"):
        raise _Reject(f"\\{ch} is not supported by this engine")
    return pattern[i:i + 2], i + 2


def _unicode_class(pattern, i, re2, in_class):
    n = len(pattern)
    if i + 2 < n and pattern[i + 2] == "{":
        end = pattern.find("}", i + 3)
        if end == -1:
            raise _Reject("unterminated \\p{...}")
        name = pattern[i + 3:end]
        next_i = end + 1
    elif i + 2 < n and pattern[i + 2].isascii() \
            and pattern[i + 2].isalpha():
        name = pattern[i + 2]
        next_i = i + 3
    else:
        raise _Reject("\\p needs a class name")
    bare = name[1:] if name.startswith("^") else name
    if name.startswith("^") and not re2:
        raise _Reject("\\p{^...} is not supported by this engine")
    if not bare:
        raise _Reject("empty \\p{} class name")
    if len(bare) <= 2:
        if bare not in _CATEGORIES:
            raise _Reject(f"unknown Unicode category \\p{{{name}}}")
    elif not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", bare):
        raise _Reject(f"invalid Unicode class name \\p{{{name}}}")
    return ("\\x00" if in_class else "."), next_i


def _digit_escape(pattern, i, re2, in_class, group_count):
    # Octal escapes need at least two digits (or a lone \0);
    # a lone \1-\9 is a backreference, which RE2 rejects and
    # the .NET-style engine resolves against defined groups.
    j = i + 1
    digits = ""
    while j < len(pattern) and len(digits) < 3 \
            and pattern[j] in "01234567":
        digits += pattern[j]
        j += 1
    if digits and (len(digits) >= 2 or digits == "0"):
        return re.escape(chr(int(digits, 8) & 0xFF)), j
    ch = pattern[i + 1]
    if in_class or re2:
        raise _Reject(
            f"\\{ch} backreferences are not supported by this "
            "engine" if re2 else f"invalid escape \\{ch}")
    if int(ch) > group_count:
        raise _Reject(f"backreference \\{ch} has no matching group")
    return pattern[i:i + 2], i + 2
