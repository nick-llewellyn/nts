#!/usr/bin/env python3
"""Enforce the Android JNI contract, R8 keep rules, and release APK invariants.

Single-source-of-truth verifier for the Android JNI boundary:
  1. Parses `rust/src/android_init.rs` (comment-stripped) to extract:
     - exported `#[unsafe(no_mangle)] pub extern "system" fn Java_*` symbols,
     - the class loaded via `loadClass(...)`, and
     - every `call_static_method(..., jni_str!(...), jni_sig!(...), ...)` call.
  2. Cross-checks `android/src/main/kotlin/.../PlatformInit.kt` for `external fun`
     parameter/return types matching each Rust `Java_*` export, and parses
     `pubspec.yaml` for the Flutter Android `pluginClass`.
  3. Validates `android/consumer-rules.pro` against the extracted contract
     (`check-rules`), including negative self-tests for drift on either side.
  4. Emits the extracted contract as JSON (`emit-jni-spec`) so
     `tool/test_android_kgp_gate.sh --test-startup` executes the real JVM JNI
     `GetStaticMethodID` lookups and calls directly from `rust/src/android_init.rs`.
  5. Validates an R8-minified release APK (`check-apk`):
     - proves R8 minification actually ran (internal `RevocationCheck` is not
       left un-obfuscated),
     - verifies every contract class and exact `.method` modifiers + JNI
       descriptor survived R8 in the APK DEX (`apkanalyzer dex code`),
     - verifies `lib/arm64-v8a/libnts_rust.so` exports every Rust `Java_*`
       JNI symbol as a defined dynamic symbol,
     - verifies `org.rustls.platformverifier.CertificateVerifier` is absent, and
     - resolves the merged manifest's `android:networkSecurityConfig` resource
       and checks 1-to-1 structure and domain parity against the source XML.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_PRIMITIVE_JNI_MAP: dict[str, tuple[str, str]] = {
    "jboolean": ("Z", "boolean"),
    "boolean": ("Z", "boolean"),
    "jbyte": ("B", "byte"),
    "byte": ("B", "byte"),
    "jchar": ("C", "char"),
    "char": ("C", "char"),
    "jshort": ("S", "short"),
    "short": ("S", "short"),
    "jint": ("I", "int"),
    "int": ("I", "int"),
    "jlong": ("J", "long"),
    "long": ("J", "long"),
    "jfloat": ("F", "float"),
    "float": ("F", "float"),
    "jdouble": ("D", "double"),
    "double": ("D", "double"),
    "void": ("V", "void"),
    "()": ("V", "void"),
}

_KOTLIN_PRIMITIVE_MAP: dict[str, tuple[str, str]] = {
    "Boolean": ("Z", "boolean"),
    "Byte": ("B", "byte"),
    "Char": ("C", "char"),
    "Short": ("S", "short"),
    "Int": ("I", "int"),
    "Long": ("J", "long"),
    "Float": ("F", "float"),
    "Double": ("D", "double"),
}

_KOTLIN_BOXED_PRIMITIVE_MAP: dict[str, tuple[str, str]] = {
    "Boolean": ("Ljava/lang/Boolean;", "java.lang.Boolean"),
    "Byte": ("Ljava/lang/Byte;", "java.lang.Byte"),
    "Char": ("Ljava/lang/Character;", "java.lang.Character"),
    "Short": ("Ljava/lang/Short;", "java.lang.Short"),
    "Int": ("Ljava/lang/Integer;", "java.lang.Integer"),
    "Long": ("Ljava/lang/Long;", "java.lang.Long"),
    "Float": ("Ljava/lang/Float;", "java.lang.Float"),
    "Double": ("Ljava/lang/Double;", "java.lang.Double"),
}

_KOTLIN_SPECIALIZED_ARRAY_MAP: dict[str, tuple[str, str]] = {
    "BooleanArray": ("[Z", "boolean[]"),
    "ByteArray": ("[B", "byte[]"),
    "CharArray": ("[C", "char[]"),
    "ShortArray": ("[S", "short[]"),
    "IntArray": ("[I", "int[]"),
    "LongArray": ("[J", "long[]"),
    "FloatArray": ("[F", "float[]"),
    "DoubleArray": ("[D", "double[]"),
}

_KOTLIN_BUILTIN_REF_MAP: dict[str, tuple[str, str]] = {
    "String": ("Ljava/lang/String;", "java.lang.String"),
    "Any": ("Ljava/lang/Object;", "java.lang.Object"),
    "CharSequence": ("Ljava/lang/CharSequence;", "java.lang.CharSequence"),
    "Throwable": ("Ljava/lang/Throwable;", "java.lang.Throwable"),
}


@dataclasses.dataclass(frozen=True)
class StaticMethodContract:
    class_name: str
    method_name: str
    jni_descriptor: str
    java_return: str
    java_params: tuple[str, ...]

    @property
    def proguard_signature(self) -> str:
        params = ", ".join(self.java_params)
        return f"public static {self.java_return} {self.method_name}({params})"


@dataclasses.dataclass(frozen=True)
class BootstrapCallContract:
    method_name: str
    jni_descriptor: str


@dataclasses.dataclass(frozen=True)
class NativeExportContract:
    symbol: str
    class_name: str
    method_name: str
    visibility: str
    rust_param_count: int
    jni_descriptor: str
    java_return: str
    java_params: tuple[str, ...]
    c_return: str
    c_params: tuple[str, ...]

    @property
    def proguard_signature(self) -> str:
        params = ", ".join(self.java_params)
        return f"{self.visibility} static native {self.java_return} {self.method_name}({params})"


@dataclasses.dataclass(frozen=True)
class AndroidJniContract:
    native_exports: tuple[NativeExportContract, ...]
    bootstrap_calls: tuple[BootstrapCallContract, ...]
    verifier_class: str
    static_methods: tuple[StaticMethodContract, ...]
    plugin_class: str


_CHAR_LIT_RE = re.compile(r"'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F_]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.))'")


def _scan_rust_raw_string(src: str, i: int) -> tuple[int, int, int] | None:
    """If src[i:] starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`),
    return `(open_quote_idx, close_quote_idx, end_idx)`."""
    n = len(src)
    if i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_"):
        return None
    ch = src[i]
    nxt = src[i + 1] if i + 1 < n else ""
    if ch == "r" and nxt in ('"', "#"):
        j = i + 1
    elif ch in ("b", "c") and nxt == "r" and i + 2 < n and src[i + 2] in ('"', "#"):
        j = i + 2
    else:
        return None
    hashes = 0
    while j < n and src[j] == "#":
        hashes += 1
        j += 1
    if j >= n or src[j] != '"':
        return None
    open_q = j
    j += 1
    closer = '"' + ("#" * hashes)
    close_q = src.find(closer, j)
    if close_q < 0:
        raise ValueError("unclosed raw string literal")
    return open_q, close_q, close_q + len(closer)


def _scan_kotlin_raw_string(src: str, i: int) -> int | None:
    """If src[i:] starts a Kotlin triple-quoted string `\"\"\"...\"\"\"`, return its end offset."""
    if src[i : i + 3] != '"""':
        return None
    n = len(src)
    end = src.find('"""', i + 3)
    if end < 0:
        raise ValueError("unclosed Kotlin raw string literal")
    # Kotlin ends a raw string at the LAST three quotes of a run of 3+ quotes (e.g. `"""foo""""`).
    while end + 3 < n and src[end + 3] == '"':
        end += 1
    return end + 3


def _blank_preserving_newlines(segment: str) -> str:
    return "".join("\n" if c == "\n" else " " for c in segment)


def strip_c_like_comments(src: str, *, nested_block: bool, rust_raw_strings: bool) -> str:
    """Strip // and /* */ comments while preserving string and char literals."""
    out: list[str] = []
    i = 0
    n = len(src)

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        # Line comment
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue

        # Block comment (nested in Rust and Kotlin)
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if nested_block and src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            if depth != 0:
                raise ValueError("unclosed block comment")
            out.append(" ")
            continue

        # Rust raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
        if rust_raw_strings:
            raw_span = _scan_rust_raw_string(src, i)
            if raw_span is not None:
                _, _, end = raw_span
                out.append(src[i:end])
                i = end
                continue

        # Kotlin triple-quoted strings
        if not rust_raw_strings:
            kt_end = _scan_kotlin_raw_string(src, i)
            if kt_end is not None:
                out.append(src[i:kt_end])
                i = kt_end
                continue

        # Normal double-quoted string literal
        if ch == '"':
            start = i
            i += 1
            closed = False
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                elif src[i] == '"':
                    i += 1
                    closed = True
                    break
                else:
                    i += 1
            if not closed:
                raise ValueError("unclosed string literal")
            out.append(src[start:i])
            continue

        # Character literal (do not consume Rust lifetimes like 'local)
        if ch == "'":
            m = _CHAR_LIT_RE.match(src, i)
            if m:
                out.append(m.group(0))
                i = m.end()
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def mask_code_literals(clean: str, *, rust_raw_strings: bool) -> str:
    """Replace string/char literal interiors with same-length spaces (preserving newlines).

    String literals keep their outer `"` delimiters (and Rust raw-string `r#*`
    delimiters) so callers can match string-literal syntax on the masked text
    while slicing literal contents from `clean` at identical offsets. Kotlin
    triple-quoted strings and char literals are blanked whole so quotes,
    parentheses, brackets, or code-like text inside literals never cause false
    matches or rejections.
    """
    out: list[str] = []
    i = 0
    n = len(clean)

    while i < n:
        ch = clean[i]

        if rust_raw_strings:
            raw_span = _scan_rust_raw_string(clean, i)
            if raw_span is not None:
                open_q, close_q, end = raw_span
                out.append(
                    clean[i : open_q + 1]
                    + _blank_preserving_newlines(clean[open_q + 1 : close_q])
                    + clean[close_q:end]
                )
                i = end
                continue

        if not rust_raw_strings:
            kt_end = _scan_kotlin_raw_string(clean, i)
            if kt_end is not None:
                out.append(_blank_preserving_newlines(clean[i:kt_end]))
                i = kt_end
                continue

        if ch == '"':
            start = i
            i += 1
            closed = False
            while i < n:
                if clean[i] == "\\" and i + 1 < n:
                    i += 2
                elif clean[i] == '"':
                    i += 1
                    closed = True
                    break
                else:
                    i += 1
            if not closed:
                raise ValueError("unclosed string literal")
            out.append('"' + _blank_preserving_newlines(clean[start + 1 : i - 1]) + '"')
            continue

        if ch == "'":
            m = _CHAR_LIT_RE.match(clean, i)
            if m:
                out.append(_blank_preserving_newlines(m.group(0)))
                i = m.end()
                continue

        out.append(ch)
        i += 1

    masked = "".join(out)
    if len(masked) != len(clean):
        raise AssertionError(f"mask_code_literals length drift: {len(masked)} != {len(clean)}")
    return masked


def jni_sig_type_to_jvm(token: str) -> tuple[str, str]:
    """Convert a jni_sig! type token into (jvm_descriptor, java_type_name)."""
    t = re.sub(r"\s+", "", token)
    if not t:
        raise ValueError("empty JNI signature type")
    dims = 0
    while t.endswith("[]"):
        dims += 1
        t = t[:-2]
    if t in _PRIMITIVE_JNI_MAP:
        desc, java_name = _PRIMITIVE_JNI_MAP[t]
        if dims > 0 and desc == "V":
            raise ValueError(f"void array is invalid: {token!r}")
        return ("[" * dims) + desc, java_name + ("[]" * dims)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+", t):
        desc = "L" + t.replace(".", "/") + ";"
        return ("[" * dims) + desc, t + ("[]" * dims)
    raise ValueError(f"unrecognized jni_sig! type token: {token!r}")


def demangle_jni_symbol(symbol: str) -> tuple[str, str]:
    """Demangle `Java_<pkg>_<Class>_<method>` (short form) into (fq_class, method)."""
    if not symbol.startswith("Java_"):
        raise ValueError(f"not a JNI Java_ symbol: {symbol!r}")
    body = symbol[len("Java_") :]
    if "__" in body:
        raise ValueError(f"overloaded JNI symbol not supported without explicit signature: {symbol!r}")
    # Split on underscores that are NOT JNI escape sequences (_1, _2, _3, _0xxxx).
    parts: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        if body[i] == "_":
            if i + 1 < n and body[i + 1] == "1":
                cur.append("_")
                i += 2
            elif i + 1 < n and body[i + 1] == "2":
                cur.append(";")
                i += 2
            elif i + 1 < n and body[i + 1] == "3":
                cur.append("[")
                i += 2
            elif i + 5 < n and body[i + 1] == "0" and re.fullmatch(r"[0-9a-fA-F]{4}", body[i + 2 : i + 6]):
                cur.append(chr(int(body[i + 2 : i + 6], 16)))
                i += 6
            else:
                parts.append("".join(cur))
                cur = []
                i += 1
        else:
            cur.append(body[i])
            i += 1
    parts.append("".join(cur))
    if len(parts) < 2 or any(not p for p in parts):
        raise ValueError(f"malformed JNI symbol: {symbol!r}")
    return ".".join(parts[:-1]), parts[-1]


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    """Given text[open_idx] == '(', return (inner_text, close_idx)."""
    if text[open_idx] != "(":
        raise ValueError(f"expected '(' at offset {open_idx}")
    depth = 0
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
        i += 1
    raise ValueError(f"unbalanced '(' starting at offset {open_idx}")


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split text on sep outside (), [], {}, <>, and string literals."""
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            cur.append(text[start:i])
            continue
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        elif ch == sep and depth == 0:
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def parse_kotlin_external_methods(
    kotlin_src: str,
) -> dict[tuple[str, str], tuple[str, str, str, tuple[str, ...]]]:
    """Parse `external fun` declarations in a Kotlin source file.

    Returns {(fq_class, method_name): (visibility, jni_descriptor, java_return, java_params)}.
    """
    clean = strip_c_like_comments(kotlin_src, nested_block=True, rust_raw_strings=False)
    masked = mask_code_literals(clean, rust_raw_strings=False)
    pkg_m = re.search(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)", masked, re.M)
    if not pkg_m:
        raise ValueError("Kotlin file missing package declaration")
    pkg = pkg_m.group(1)

    imports: dict[str, str] = {}
    for im in re.finditer(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?", masked, re.M):
        fq = im.group(1)
        alias = im.group(2) or fq.rsplit(".", 1)[-1]
        imports[alias] = fq

    # Locate top-level object/class name containing external funs.
    cls_m = re.search(r"\b(?:object|class)\s+([A-Za-z_][A-Za-z0-9_]*)", masked)
    if not cls_m:
        raise ValueError("Kotlin file missing object/class declaration")
    fq_class = f"{pkg}.{cls_m.group(1)}"

    def kt_type_to_jvm(raw: str, *, boxed: bool = False, is_return: bool = False) -> tuple[str, str]:
        t = raw.strip()
        nullable = False
        if t.endswith("?"):
            nullable = True
            t = t[:-1].rstrip()
        if t.endswith("?"):
            raise ValueError(f"invalid Kotlin nullable type {raw!r} in {fq_class}")

        base = t[len("kotlin.") :] if t.startswith("kotlin.") else t

        if base == "Unit":
            if is_return and not nullable and not boxed:
                return "V", "void"
            return "Lkotlin/Unit;", "kotlin.Unit"
        if base in _KOTLIN_PRIMITIVE_MAP:
            if nullable or boxed:
                return _KOTLIN_BOXED_PRIMITIVE_MAP[base]
            return _KOTLIN_PRIMITIVE_MAP[base]
        if base in _KOTLIN_SPECIALIZED_ARRAY_MAP:
            return _KOTLIN_SPECIALIZED_ARRAY_MAP[base]
        if base in _KOTLIN_BUILTIN_REF_MAP:
            return _KOTLIN_BUILTIN_REF_MAP[base]
        arr_m = re.fullmatch(r"Array<\s*(.+?)\s*>", base)
        if arr_m:
            elem_desc, elem_java = kt_type_to_jvm(arr_m.group(1), boxed=True, is_return=False)
            return "[" + elem_desc, elem_java + "[]"
        if t in imports:
            fq = imports[t]
            return "L" + fq.replace(".", "/") + ";", fq
        if "." in t:
            return "L" + t.replace(".", "/") + ";", t
        raise ValueError(f"cannot resolve Kotlin type {raw!r} in {fq_class}")

    results: dict[tuple[str, str], tuple[str, str, str, tuple[str, ...]]] = {}
    for m in re.finditer(r"(?:\b(private|public|protected|internal)\s+)?external\s+fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", masked):
        raw_vis = m.group(1) or "public"
        if raw_vis == "internal":
            raw_vis = "public"
        method_name = m.group(2)
        params_str, close_idx = _extract_balanced_parens(masked, m.end() - 1)
        ret_m = re.match(r"\s*:\s*([A-Za-z0-9_.<>?]+)", masked[close_idx + 1 :])
        ret_raw = ret_m.group(1) if ret_m else "Unit"
        ret_desc, ret_java = kt_type_to_jvm(ret_raw, is_return=True)

        param_descs: list[str] = []
        param_javas: list[str] = []
        for param in _split_top_level(params_str):
            if ":" not in param:
                raise ValueError(f"malformed Kotlin parameter {param!r} in {method_name}")
            pname, ptype = param.split(":", 1)
            if re.search(r"\bvararg\b", pname):
                raise ValueError(f"unsupported vararg Kotlin parameter {param!r} in {method_name}")
            pdesc, pjava = kt_type_to_jvm(ptype, is_return=False)
            param_descs.append(pdesc)
            param_javas.append(pjava)

        jni_desc = f"({''.join(param_descs)}){ret_desc}"
        results[(fq_class, method_name)] = (raw_vis, jni_desc, ret_java, tuple(param_javas))

    return results


def parse_pubspec_android_plugin(pubspec_text: str) -> str:
    """Extract `<package>.<pluginClass>` from pubspec.yaml's `flutter.plugin.platforms.android` stanza."""
    path_stack: list[tuple[int, str]] = []
    pkg = None
    plugin_cls = None
    for raw in pubspec_text.splitlines():
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        content = stripped.strip()
        if content.startswith("-"):
            continue
        while path_stack and path_stack[-1][0] >= indent:
            path_stack.pop()
        if content.endswith(":"):
            key = content[:-1].strip()
            path_stack.append((indent, key))
            continue
        cur_path = [k for _, k in path_stack]
        if cur_path == ["flutter", "plugin", "platforms", "android"]:
            m = re.match(r"^(package|pluginClass)\s*:\s*([^\s]+)\s*$", content)
            if m:
                key, val = m.group(1), m.group(2).strip("'\"")
                if key == "package":
                    pkg = val
                elif key == "pluginClass":
                    plugin_cls = val
    if not pkg or not plugin_cls:
        raise ValueError(f"could not extract Android plugin package/pluginClass from pubspec.yaml (pkg={pkg!r}, pluginClass={plugin_cls!r})")
    return f"{pkg}.{plugin_cls}"


def _strip_rust_generics(type_str: str) -> str:
    """Remove balanced `<...>` generic/lifetime parameter lists from a Rust type."""
    out: list[str] = []
    depth = 0
    for ch in type_str:
        if ch == "<":
            depth += 1
        elif ch == ">":
            if depth == 0:
                raise ValueError(f"unbalanced '>' in Rust type {type_str!r}")
            depth -= 1
        elif depth == 0:
            out.append(ch)
    if depth != 0:
        raise ValueError(f"unbalanced '<' in Rust type {type_str!r}")
    return "".join(out)


def _normalize_rust_type_base(param_decl: str) -> str:
    """Extract normalized Rust type name from `pattern: Type` (dropping generics and jni:: prefixes)."""
    if ":" not in param_decl:
        raise ValueError(f"malformed Rust parameter declaration: {param_decl!r}")
    _, raw_type = param_decl.split(":", 1)
    t = _strip_rust_generics(raw_type).strip()
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"\s*::\s*", "::", t)
    ptr_prefix = ""
    if t.startswith("*mut "):
        ptr_prefix = "*mut "
        t = t[len("*mut ") :].strip()
    elif t.startswith("*const "):
        ptr_prefix = "*const "
        t = t[len("*const ") :].strip()
    for prefix in ("jni::objects::", "jni::sys::", "jni::", "sys::"):
        if t.startswith(prefix):
            t = t[len(prefix) :]
            break
    return ptr_prefix + t


def _split_jni_param_descriptors(jni_descriptor: str) -> tuple[list[str], str]:
    """Split a JVM method descriptor `(args)ret` into (list_of_arg_descriptors, ret_descriptor)."""
    m = re.fullmatch(r"\(([^)]*)\)(.+)", jni_descriptor)
    if not m:
        raise ValueError(f"malformed JVM method descriptor: {jni_descriptor!r}")
    raw_args, ret = m.group(1), m.group(2)
    args: list[str] = []
    i = 0
    n = len(raw_args)
    while i < n:
        start = i
        while i < n and raw_args[i] == "[":
            i += 1
        if i >= n:
            raise ValueError(f"truncated array descriptor in {jni_descriptor!r}")
        if raw_args[i] == "L":
            end = raw_args.find(";", i)
            if end < 0:
                raise ValueError(f"unterminated object descriptor in {jni_descriptor!r}")
            i = end + 1
        elif raw_args[i] in "ZBCSIJFD":
            i += 1
        else:
            raise ValueError(f"unexpected descriptor char {raw_args[i]!r} in {jni_descriptor!r}")
        args.append(raw_args[start:i])
    return args, ret


_RUST_PRIMITIVE_JNI_TYPES: dict[str, tuple[str, str, str]] = {
    "jboolean": ("Z", "boolean", "jboolean"),
    "jbyte": ("B", "byte", "jbyte"),
    "jchar": ("C", "char", "jchar"),
    "jshort": ("S", "short", "jshort"),
    "jint": ("I", "int", "jint"),
    "jlong": ("J", "long", "jlong"),
    "jfloat": ("F", "float", "jfloat"),
    "jdouble": ("D", "double", "jdouble"),
}


def _validate_rust_jni_return(symbol: str, rust_ret: str) -> tuple[str, str, str]:
    """Validate a Rust `extern "system" fn Java_*` return type -> (jni_desc, java_type, c_type)."""
    norm = _normalize_rust_type_base(f"ret: {rust_ret}")
    if norm in ("()", "void"):
        return "V", "void", "void"
    if norm in _RUST_PRIMITIVE_JNI_TYPES:
        return _RUST_PRIMITIVE_JNI_TYPES[norm]
    raise ValueError(f"unsupported Rust JNI export return type {rust_ret!r} (normalized {norm!r}) on {symbol}")


def _validate_rust_jni_export_params(
    symbol: str,
    rust_params: list[str],
    kt_param_descs: list[str],
) -> tuple[str, ...]:
    """Validate Rust JNI envelope and argument types against Kotlin's JVM descriptors.

    Returns the corresponding C JNI parameter list (e.g. `("JNIEnv *env", "jclass cls", "jobject arg0")`).
    """
    if len(rust_params) < 2:
        raise ValueError(f"JNI export {symbol} has fewer than 2 envelope parameters: {rust_params}")

    env_base = _normalize_rust_type_base(rust_params[0])
    if env_base not in ("EnvUnowned", "JNIEnv", "Env", "*mut JNIEnv"):
        raise ValueError(
            f"JNI export {symbol} parameter 0 must be a JNI environment type "
            f"(EnvUnowned/JNIEnv/Env/*mut JNIEnv), got {rust_params[0]!r}"
        )

    cls_base = _normalize_rust_type_base(rust_params[1])
    if cls_base not in ("JClass", "jclass"):
        raise ValueError(
            f"JNI export {symbol} parameter 1 for static native method must be JClass/jclass, "
            f"got {rust_params[1]!r}"
        )

    rust_java_params = rust_params[2:]
    if len(rust_java_params) != len(kt_param_descs):
        raise ValueError(
            f"JNI export {symbol} takes {len(rust_java_params)} Java arg(s) in Rust, "
            f"but Kotlin declares {len(kt_param_descs)}: {kt_param_descs}"
        )

    c_params: list[str] = ["JNIEnv *env", "jclass cls"]
    for idx, (rparam, kt_desc) in enumerate(zip(rust_java_params, kt_param_descs)):
        rbase = _normalize_rust_type_base(rparam)
        if rbase in _RUST_PRIMITIVE_JNI_TYPES:
            expected_desc, _, c_type = _RUST_PRIMITIVE_JNI_TYPES[rbase]
            if kt_desc != expected_desc:
                raise ValueError(
                    f"JNI export {symbol} arg {idx} has incompatible Rust type {rparam!r} "
                    f"(JVM {expected_desc}) vs Kotlin descriptor {kt_desc!r}"
                )
            c_params.append(f"{c_type} arg{idx}")
        elif rbase in ("JObject", "jobject"):
            if not (kt_desc.startswith("L") and kt_desc.endswith(";")):
                raise ValueError(
                    f"JNI export {symbol} arg {idx} has Rust object type {rparam!r} "
                    f"incompatible with Kotlin descriptor {kt_desc!r}"
                )
            c_params.append(f"jobject arg{idx}")
        elif rbase in ("JString", "jstring"):
            if kt_desc != "Ljava/lang/String;":
                raise ValueError(
                    f"JNI export {symbol} arg {idx} has Rust string type {rparam!r} "
                    f"incompatible with Kotlin descriptor {kt_desc!r}"
                )
            c_params.append(f"jstring arg{idx}")
        elif rbase in ("JClass", "jclass"):
            if kt_desc != "Ljava/lang/Class;":
                raise ValueError(
                    f"JNI export {symbol} arg {idx} has Rust class type {rparam!r} "
                    f"incompatible with Kotlin descriptor {kt_desc!r}"
                )
            c_params.append(f"jclass arg{idx}")
        elif rbase in ("JByteArray", "jbyteArray"):
            if kt_desc != "[B":
                raise ValueError(
                    f"JNI export {symbol} arg {idx} has Rust byte[] type {rparam!r} "
                    f"incompatible with Kotlin descriptor {kt_desc!r}"
                )
            c_params.append(f"jbyteArray arg{idx}")
        elif rbase in ("JObjectArray", "jobjectArray"):
            if not (kt_desc.startswith("[L") or kt_desc.startswith("[[")):
                raise ValueError(
                    f"JNI export {symbol} arg {idx} has Rust object-array type {rparam!r} "
                    f"incompatible with Kotlin descriptor {kt_desc!r}"
                )
            c_params.append(f"jobjectArray arg{idx}")
        else:
            raise ValueError(
                f"JNI export {symbol} arg {idx} has unsupported Rust JNI type {rparam!r} "
                f"(normalized {rbase!r}) against Kotlin descriptor {kt_desc!r}"
            )

    return tuple(c_params)


_RUST_STR_ARG_RE = r'(?<![A-Za-z0-9_])(?:r#*)?"([^"]*)"#*'


def _extract_jni_call_sig(inner_masked: str, inner_clean: str, call_kind: str) -> tuple[str, str, str, tuple[str, ...]]:
    """Parse `(method_name, jni_desc, java_ret, java_params)` from a call_*_method argument list."""
    name_matches = [
        inner_clean[m.start(1) : m.end(1)]
        for m in re.finditer(rf"jni_str!\s*\(\s*{_RUST_STR_ARG_RE}\s*\)", inner_masked)
    ]
    if len(name_matches) != 1 or not name_matches[0]:
        raise ValueError(f"expected 1 non-empty jni_str! in {call_kind}, got {name_matches}: {inner_clean!r}")
    method_name = name_matches[0]

    sig_m = re.search(r"jni_sig!\s*\(", inner_masked)
    if not sig_m:
        raise ValueError(f"missing jni_sig! in {call_kind}({method_name!r})")
    sig_inner, _ = _extract_balanced_parens(inner_masked, sig_m.end() - 1)
    sig_parts = re.fullmatch(r"\s*\(([^)]*)\)\s*->\s*(.+?)\s*", sig_inner, re.S)
    if not sig_parts:
        raise ValueError(f"could not parse jni_sig!({sig_inner!r}) for {method_name!r}")

    raw_params = [p.strip() for p in sig_parts.group(1).split(",") if p.strip()]
    param_descs: list[str] = []
    param_javas: list[str] = []
    for p in raw_params:
        pdesc, pjava = jni_sig_type_to_jvm(p)
        param_descs.append(pdesc)
        param_javas.append(pjava)
    ret_desc, ret_java = jni_sig_type_to_jvm(sig_parts.group(2))
    jni_desc = f"({''.join(param_descs)}){ret_desc}"
    return method_name, jni_desc, ret_java, tuple(param_javas)


def validate_bootstrap_calls(contract: AndroidJniContract) -> None:
    """Validate that Rust's JNI bootstrap `call_method` names and descriptors match Android/JDK APIs."""
    expected = (
        BootstrapCallContract("getClassLoader", "()Ljava/lang/ClassLoader;"),
        BootstrapCallContract("loadClass", "(Ljava/lang/String;)Ljava/lang/Class;"),
    )
    if contract.bootstrap_calls != expected:
        raise ValueError(
            f"unexpected JNI bootstrap call_method sequence in android_init.rs: "
            f"expected {expected!r}, got {contract.bootstrap_calls!r}"
        )


def parse_rust_jni_contract(rust_src: str, platform_init_kt_src: str, pubspec_text: str) -> AndroidJniContract:
    """Parse the authoritative Android JNI contract from Rust, PlatformInit.kt, and pubspec.yaml."""
    clean = strip_c_like_comments(rust_src, nested_block=True, rust_raw_strings=True)
    masked = mask_code_literals(clean, rust_raw_strings=True)
    kt_externals = parse_kotlin_external_methods(platform_init_kt_src)
    plugin_class = parse_pubspec_android_plugin(pubspec_text)

    # 1. Exported Rust -> JVM JNI symbols (`#[unsafe(no_mangle)] pub extern "system" fn Java_*`).
    export_re = re.compile(
        r"#\[\s*(?:unsafe\s*\(\s*)?no_mangle\s*\)?\s*\]"
        r"(?:\s*#\[[^\]]*\])*"
        r'\s*pub\s+extern\s+("[^"]*")\s+fn\s+(Java_[A-Za-z0-9_]+)\s*(?:<[^>]*>)?\s*\(',
        re.S,
    )
    native_exports: list[NativeExportContract] = []
    for m in export_re.finditer(masked):
        if clean[m.start(1) : m.end(1)] != '"system"':
            continue
        symbol = m.group(2)
        fq_class, method_name = demangle_jni_symbol(symbol)
        params_str, close_idx = _extract_balanced_parens(masked, m.end() - 1)
        rust_params = _split_top_level(params_str)

        ret_m = re.match(r"\s*(?:->\s*([A-Za-z0-9_:<>()]+))?\s*\{", masked[close_idx + 1 :])
        if not ret_m:
            raise ValueError(f"could not parse return type for JNI export {symbol}")
        rust_ret = (ret_m.group(1) or "()").strip()
        ret_desc, ret_java, c_ret = _validate_rust_jni_return(symbol, rust_ret)

        key = (fq_class, method_name)
        if key not in kt_externals:
            raise ValueError(
                f"Rust JNI export {symbol} expects external fun {fq_class}.{method_name}, "
                f"which was not found in PlatformInit.kt (found: {sorted(kt_externals)})"
            )
        kt_vis, kt_desc, kt_ret_java, kt_params = kt_externals[key]
        kt_param_descs, kt_ret_desc = _split_jni_param_descriptors(kt_desc)
        c_params = _validate_rust_jni_export_params(symbol, rust_params, kt_param_descs)
        if kt_ret_java != ret_java or kt_ret_desc != ret_desc:
            raise ValueError(
                f"JNI export {symbol} returns {ret_java} ({ret_desc}) in Rust, "
                f"but PlatformInit.kt declares {kt_ret_java} ({kt_desc})"
            )

        native_exports.append(
            NativeExportContract(
                symbol=symbol,
                class_name=fq_class,
                method_name=method_name,
                visibility=kt_vis,
                rust_param_count=len(kt_param_descs),
                jni_descriptor=kt_desc,
                java_return=ret_java,
                java_params=kt_params,
                c_return=c_ret,
                c_params=c_params,
            )
        )

    if not native_exports:
        raise ValueError("no #[unsafe(no_mangle)] pub extern \"system\" fn Java_* export found in android_init.rs")

    # Also fail if PlatformInit.kt declares an external fun with no matching Rust export.
    exported_keys = {(e.class_name, e.method_name) for e in native_exports}
    extra_kt = set(kt_externals) - exported_keys
    if extra_kt:
        raise ValueError(f"PlatformInit.kt declares external fun(s) with no Rust JNI export: {sorted(extra_kt)}")

    # 2. Bootstrap `call_method` invocations (`context.getClassLoader()` and `classLoader.loadClass(...)`).
    bootstrap_calls: list[BootstrapCallContract] = []
    for m in re.finditer(r"\.\s*call_method\s*\(", masked):
        inner_masked, close_idx = _extract_balanced_parens(masked, m.end() - 1)
        inner_clean = clean[m.end() : close_idx]
        bm_name, bm_desc, _, _ = _extract_jni_call_sig(inner_masked, inner_clean, "call_method")
        bootstrap_calls.append(BootstrapCallContract(method_name=bm_name, jni_descriptor=bm_desc))
    if len(bootstrap_calls) != 2:
        raise ValueError(
            f"expected exactly 2 bootstrap call_method sites (getClassLoader, loadClass) in android_init.rs, "
            f"got {bootstrap_calls!r}"
        )

    # 3. Target class resolved via `class_loader.loadClass(env.new_string("..."))`.
    load_classes: list[str] = []
    for m in re.finditer(rf"env\s*\.\s*new_string\s*\(\s*{_RUST_STR_ARG_RE}\s*\)", masked):
        cand = clean[m.start(1) : m.end(1)]
        if re.fullmatch(r"[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+\.[A-Z][A-Za-z0-9_]*", cand):
            load_classes.append(cand)
    if len(set(load_classes)) != 1:
        raise ValueError(f"expected exactly 1 Java class loaded via env.new_string in android_init.rs, got {load_classes}")
    verifier_class = load_classes[0]

    # 4. Every `call_static_method(..., jni_str!(...), jni_sig!(...), ...)` call.
    static_methods: list[StaticMethodContract] = []
    seen_methods: dict[tuple[str, str], StaticMethodContract] = {}
    for m in re.finditer(r"\.\s*call_static_method\s*\(", masked):
        inner_masked, close_idx = _extract_balanced_parens(masked, m.end() - 1)
        inner_clean = clean[m.end() : close_idx]
        method_name, jni_desc, ret_java, param_javas = _extract_jni_call_sig(
            inner_masked, inner_clean, "call_static_method"
        )
        entry = StaticMethodContract(
            class_name=verifier_class,
            method_name=method_name,
            jni_descriptor=jni_desc,
            java_return=ret_java,
            java_params=param_javas,
        )
        key = (verifier_class, method_name)
        if key in seen_methods and seen_methods[key] != entry:
            raise ValueError(f"conflicting call_static_method signatures for {key}: {seen_methods[key]} vs {entry}")
        if key not in seen_methods:
            seen_methods[key] = entry
            static_methods.append(entry)

    if not static_methods:
        raise ValueError("no call_static_method(...) sites found in android_init.rs")

    return AndroidJniContract(
        native_exports=tuple(native_exports),
        bootstrap_calls=tuple(bootstrap_calls),
        verifier_class=verifier_class,
        static_methods=tuple(static_methods),
        plugin_class=plugin_class,
    )


def _normalize_proguard_member(stmt: str) -> str:
    """Normalize whitespace in a ProGuard member rule for exact semantic comparison."""
    s = re.sub(r"\s+", " ", stmt.strip())
    s = re.sub(r"\s*\(\s*", "(", s)
    s = re.sub(r"\s*\)\s*", ")", s)
    s = re.sub(r"\s*,\s*", ", ", s)
    s = re.sub(r"\s*\[\s*\]", "[]", s)
    return s


def parse_proguard_keep_rules(rules_text: str) -> dict[str, set[str]]:
    """Parse unconditional `-keep class <fqcn> { <members...> }` rules (comment-stripped).

    Excludes conditional rules preceded by `-if ...` and rules weakened by
    shrink/obfuscation/optimization modifiers (e.g. `,allowshrinking`,
    `,allowobfuscation`), since neither guarantees unconditional JNI protection
    across arbitrary consuming apps.
    """
    clean_lines = [line.split("#", 1)[0] for line in rules_text.splitlines()]
    clean = "\n".join(clean_lines)

    # Locate every top-level `-<directive>[,<mod>...]` token at brace depth 0.
    directive_re = re.compile(r"(?<!\S)-([A-Za-z][A-Za-z0-9_-]*)((?:,[A-Za-z0-9_-]+)*)(?=\s|$|\{)")
    directives: list[tuple[int, int, str, str]] = []
    depth = 0
    i = 0
    n = len(clean)
    while i < n:
        ch = clean[i]
        if ch == "{":
            depth += 1
            i += 1
        elif ch == "}":
            if depth == 0:
                raise ValueError("unexpected '}' outside ProGuard block")
            depth -= 1
            i += 1
        elif depth == 0 and ch == "-":
            m = directive_re.match(clean, i)
            if m:
                directives.append((m.start(), m.end(), m.group(1), m.group(2)))
                i = m.end()
                continue
            i += 1
        else:
            i += 1
    if depth != 0:
        raise ValueError("unclosed '{' in ProGuard rules")

    kept: dict[str, set[str]] = {}
    pending_if = False
    for idx, (_, body_start, name, mods) in enumerate(directives):
        body_end = directives[idx + 1][0] if idx + 1 < len(directives) else n
        body_text = clean[body_start:body_end]

        if name == "if":
            pending_if = True
            continue
        is_conditional = pending_if
        pending_if = False
        if is_conditional:
            continue

        mod_list = [m for m in mods.split(",") if m]
        if name != "keep" or any(m != "includedescriptorclasses" for m in mod_list):
            continue

        m_cls = re.fullmatch(r"\s*class\s+([A-Za-z0-9_$.*]+)\s*\{([^{}]*)\}\s*", body_text, re.S)
        if not m_cls:
            continue
        cls = m_cls.group(1)
        members = kept.setdefault(cls, set())
        for stmt in m_cls.group(2).split(";"):
            norm = _normalize_proguard_member(stmt)
            if norm:
                members.add(norm)

    return kept


def validate_consumer_rules(contract: AndroidJniContract, rules_text: str) -> None:
    """Verify android/consumer-rules.pro explicitly keeps every JNI and plugin entry point."""
    kept = parse_proguard_keep_rules(rules_text)

    # 1. Native exports (`PlatformInit.nativeInit`).
    for exp in contract.native_exports:
        members = kept.get(exp.class_name)
        if not members:
            raise ValueError(f"consumer-rules.pro missing -keep class {exp.class_name}")
        expected = _normalize_proguard_member(exp.proguard_signature)
        if expected not in members:
            raise ValueError(
                f"consumer-rules.pro missing exact keep member for {exp.symbol}: "
                f"expected {expected!r}, got {sorted(members)}"
            )

    # 2. Rust -> Kotlin static methods (`AndroidCertVerifier.{isAvailable,verifyCertificateChain}`).
    verifier_members = kept.get(contract.verifier_class)
    if not verifier_members:
        raise ValueError(f"consumer-rules.pro missing -keep class {contract.verifier_class}")
    for sm in contract.static_methods:
        expected = _normalize_proguard_member(sm.proguard_signature)
        if expected not in verifier_members:
            raise ValueError(
                f"consumer-rules.pro missing exact keep member for {sm.class_name}.{sm.method_name}: "
                f"expected {expected!r}, got {sorted(verifier_members)}"
            )

    # 3. FlutterPlugin class (`NtsPlugin`).
    plugin_members = kept.get(contract.plugin_class)
    if not plugin_members:
        raise ValueError(f"consumer-rules.pro missing -keep class {contract.plugin_class}")
    if "*" not in plugin_members and "public <init>()" not in plugin_members and "<init>()" not in plugin_members:
        raise ValueError(
            f"consumer-rules.pro for {contract.plugin_class} does not keep constructor/members: {sorted(plugin_members)}"
        )


def parse_dex_method_lines(dex_code_text: str) -> dict[str, set[str]]:
    """Parse `.method <modifiers...> <name><descriptor>` lines from `apkanalyzer dex code`."""
    methods: dict[str, set[str]] = {}
    for line in dex_code_text.splitlines():
        s = line.strip()
        if not s.startswith(".method "):
            continue
        tokens = s.split()
        if len(tokens) < 2:
            continue
        sig = tokens[-1]
        modifiers = set(tokens[1:-1])
        methods[sig] = modifiers
    return methods


def validate_dex_contract(
    contract: AndroidJniContract,
    defined_classes: set[str],
    class_dex_code: dict[str, str],
) -> None:
    """Validate that an R8-minified release APK preserved the exact JNI contract."""
    # 1. Confirm R8 minification actually ran (internal helper class must not be kept un-obfuscated).
    if "com.nllewellyn.nts.RevocationCheck" in defined_classes:
        raise ValueError(
            "APK appears unminified: internal class com.nllewellyn.nts.RevocationCheck is still "
            "defined un-obfuscated (expected R8 release build with isMinifyEnabled=true)"
        )

    # 2. Confirm no legacy rustls-platform-verifier AAR classes remain in the APK.
    aar_classes = sorted(c for c in defined_classes if c.startswith("org.rustls.platformverifier."))
    if aar_classes:
        raise ValueError(f"unexpected rustls-platform-verifier AAR class(es) present in APK: {aar_classes}")

    # 3. Check native exports (`PlatformInit.nativeInit`).
    for exp in contract.native_exports:
        if exp.class_name not in defined_classes:
            raise ValueError(f"missing kept JNI bootstrap class in release APK: {exp.class_name}")
        methods = parse_dex_method_lines(class_dex_code.get(exp.class_name, ""))
        sig = f"{exp.method_name}{exp.jni_descriptor}"
        if sig not in methods:
            raise ValueError(f"missing kept DEX method {exp.class_name}.{sig}; found {sorted(methods)}")
        mods = methods[sig]
        if "static" not in mods or "native" not in mods:
            raise ValueError(f"DEX method {exp.class_name}.{sig} missing static/native modifiers: {sorted(mods)}")

    # 4. Check Rust -> Kotlin static methods (`AndroidCertVerifier.{isAvailable,verifyCertificateChain}`).
    if contract.verifier_class not in defined_classes:
        raise ValueError(f"missing kept verifier class in release APK: {contract.verifier_class}")
    verifier_methods = parse_dex_method_lines(class_dex_code.get(contract.verifier_class, ""))
    for sm in contract.static_methods:
        sig = f"{sm.method_name}{sm.jni_descriptor}"
        if sig not in verifier_methods:
            raise ValueError(
                f"missing kept DEX method {sm.class_name}.{sig} in release APK; found {sorted(verifier_methods)}"
            )
        mods = verifier_methods[sig]
        if "public" not in mods or "static" not in mods:
            raise ValueError(f"DEX method {sm.class_name}.{sig} missing public/static modifiers: {sorted(mods)}")

    # 5. Check FlutterPlugin class + public zero-arg constructor (`NtsPlugin.<init>()V`) and public instance onAttachedToEngine.
    if contract.plugin_class not in defined_classes:
        raise ValueError(f"missing kept FlutterPlugin class in release APK: {contract.plugin_class}")
    plugin_methods = parse_dex_method_lines(class_dex_code.get(contract.plugin_class, ""))
    if "<init>()V" not in plugin_methods or "public" not in plugin_methods["<init>()V"]:
        raise ValueError(
            f"missing kept public <init>()V on {contract.plugin_class}; found {sorted(plugin_methods)}"
        )
    attached = [
        (sig, mods)
        for sig, mods in plugin_methods.items()
        if sig.startswith("onAttachedToEngine(") and "public" in mods and "static" not in mods
    ]
    if not attached:
        raise ValueError(
            f"missing kept public instance onAttachedToEngine on {contract.plugin_class}; found {sorted(plugin_methods)}"
        )


def validate_elf_jni_exports(contract: AndroidJniContract, nm_defined_dyn_output: str) -> None:
    """Verify that libnts_rust.so exports every Rust `Java_*` JNI symbol as a defined text symbol."""
    exported_text_syms: set[str] = set()
    for line in nm_defined_dyn_output.splitlines():
        parts = line.strip().split()
        # `nm -D --defined-only` format: `<addr> <type> <symbol>` (e.g., `0000000000189d2c T Java_...`)
        if len(parts) >= 3 and parts[1] in ("T", "W"):
            exported_text_syms.add(parts[2].split("@", 1)[0])
    for exp in contract.native_exports:
        if exp.symbol not in exported_text_syms:
            raise ValueError(
                f"libnts_rust.so missing exported dynamic JNI symbol {exp.symbol} "
                f"(found Java_* symbols: {sorted(s for s in exported_text_syms if s.startswith('Java_'))})"
            )


def resolve_manifest_nsc_files(manifest_str: str, resources_str: str) -> list[str]:
    """Resolve all compiled XML resource files for the manifest's `android:networkSecurityConfig`.

    Collects every config qualifier variant (e.g. `()`, `(v24)`, `(v28)`) under
    the referenced resource ID so a version-qualified override cannot bypass
    policy validation on newer Android releases. Rejects non-file (e.g. alias /
    reference) and non-XML variants on `xml/network_security_config`.
    """
    mroot = ET.fromstring(manifest_str)
    apps = mroot.findall("application")
    if len(apps) != 1:
        raise ValueError(f"expected 1 <application> in APK manifest, got {len(apps)}")
    cfg_ref = apps[0].attrib.get(f"{ANDROID_NS}networkSecurityConfig")
    if not cfg_ref:
        raise ValueError("APK merged manifest <application> missing android:networkSecurityConfig")

    res_map: dict[str, tuple[str, list[str]]] = {}
    cur_id: str | None = None
    cur_name: str | None = None
    cur_indent: int | None = None
    for line in resources_str.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        m = re.match(r"^\s*resource\s+(0x[0-9a-fA-F]+)\s+(\S+)", line)
        if m:
            cur_id, cur_name, cur_indent = m.group(1).lower(), m.group(2), indent
            existing = res_map.get(cur_id)
            if existing is not None and existing[0] != cur_name:
                raise ValueError(f"conflicting resource names for {cur_id}: {existing[0]} vs {cur_name}")
            res_map.setdefault(cur_id, (cur_name, []))
            continue
        if cur_indent is not None and indent <= cur_indent:
            cur_id = None
            cur_name = None
            cur_indent = None
            continue
        if cur_id is not None and cur_name is not None:
            stripped = line.strip()
            fm = re.match(r"^\([^)]*\)\s+\(file\)\s+(\S+)\s+type=(\S+)(?:\s|$)", stripped)
            if fm:
                if cur_name == "xml/network_security_config" and fm.group(2) != "XML":
                    raise ValueError(f"non-XML resource variant for {cur_name}: {stripped}")
                if fm.group(2) == "XML":
                    res_map[cur_id][1].append(fm.group(1))
            elif cur_name == "xml/network_security_config":
                raise ValueError(f"non-file resource variant for {cur_name}: {stripped}")

    if cfg_ref.startswith("@ref/0x"):
        rid = cfg_ref[len("@ref/") :].lower()
        if rid not in res_map or not res_map[rid][1]:
            raise ValueError(f"manifest networkSecurityConfig {cfg_ref} not found in APK resources")
        rname, rfiles = res_map[rid]
        if rname != "xml/network_security_config":
            raise ValueError(f"manifest points to {rname} ({rfiles}), expected xml/network_security_config")
        return rfiles
    if cfg_ref == "@xml/network_security_config":
        matches = [rfiles for rn, rfiles in res_map.values() if rn == "xml/network_security_config" and rfiles]
        if len(matches) != 1:
            raise ValueError(f"expected 1 xml/network_security_config resource, got {matches}")
        return matches[0]
    raise ValueError(f"unexpected android:networkSecurityConfig reference {cfg_ref!r}")


_NSC_DOMAIN_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def _validate_nsc_domain_host(host: str, origin: str) -> None:
    """Validate that a network_security_config `<domain>` host is a strict multi-label DNS hostname."""
    if not host or host != host.strip() or len(host) > 253 or not _NSC_DOMAIN_HOST_RE.fullmatch(host):
        raise ValueError(f"malformed {origin} <domain> host: {host!r}")
    if host.rsplit(".", 1)[-1].isdigit():
        raise ValueError(f"numeric TLD / IP literal not allowed in {origin} <domain>: {host!r}")


def _parse_aapt2_bool(raw_rhs: str, label: str) -> bool:
    """Parse an aapt2 xmltree boolean attribute value (e.g. `false`, `(type 0x12)0x0`, `0xffffffff`)."""
    val = re.sub(r"^\(type\s+0x12\)", "", raw_rhs.strip()).split("(")[0].strip().lower()
    if val in ("true", "-1", "0xffffffff"):
        return True
    if val in ("false", "0", "0x0"):
        return False
    raise ValueError(f"unexpected APK boolean value for {label}: {raw_rhs!r}")


def parse_source_nsc_domains_str(xml_text: str) -> list[tuple[str, bool]]:
    """Validate source `network_security_config.xml` structure and extract ordered `(host, includeSubdomains)` entries."""
    src_root = ET.fromstring(xml_text)
    if src_root.tag != "network-security-config" or src_root.attrib:
        raise ValueError(f"unexpected source XML root <{src_root.tag}> attrs={src_root.attrib!r}")
    children = list(src_root)
    if [c.tag for c in children] != ["base-config", "domain-config"]:
        raise ValueError(f"expected source XML children [base-config, domain-config], got {[c.tag for c in children]}")
    base_cfg, dom_cfg = children
    if base_cfg.attrib != {"cleartextTrafficPermitted": "false"} or list(base_cfg):
        raise ValueError(f"unexpected source XML <base-config>: attrs={base_cfg.attrib!r}, children={len(list(base_cfg))}")
    if dom_cfg.attrib != {"cleartextTrafficPermitted": "true"}:
        raise ValueError(f"unexpected source XML <domain-config> attrs: {dom_cfg.attrib!r}")
    expected: list[tuple[str, bool]] = []
    seen_hosts: set[str] = set()
    for d in list(dom_cfg):
        if d.tag != "domain":
            raise ValueError(f"unexpected child <{d.tag}> in source XML <domain-config>")
        if list(d):
            raise ValueError(f"source XML <domain> must not have nested elements: {d.text!r}")
        if set(d.attrib) != {"includeSubdomains"}:
            raise ValueError(f"source XML <domain> has unexpected attributes: {d.attrib!r}")
        raw_inc = d.attrib["includeSubdomains"]
        if raw_inc not in ("true", "false"):
            raise ValueError(f"source XML <domain> has invalid includeSubdomains={raw_inc!r}")
        host = d.text or ""
        _validate_nsc_domain_host(host, "source XML")
        if host in seen_hosts:
            raise ValueError(f"duplicate host in source XML <domain-config>: {host!r}")
        seen_hosts.add(host)
        expected.append((host, raw_inc == "true"))
    if not expected:
        raise ValueError("source XML <domain-config> contains no <domain> entries")
    return expected


def parse_source_nsc_domains(src_nsc_path: str) -> list[tuple[str, bool]]:
    """Extract ordered `(host, includeSubdomains)` entries faithfully from source `network_security_config.xml`."""
    return parse_source_nsc_domains_str(open(src_nsc_path, encoding="utf-8").read())


def validate_apk_xmltree(tree_str: str, expected_domains: list[tuple[str, bool]]) -> None:
    """Validate compiled APK network_security_config xmltree structure and 1:1 domain parity."""
    stack: list[tuple[int, str]] = []
    root_seen = False
    root_children: list[str] = []
    base_clear: bool | None = None
    dom_clear: bool | None = None
    apk_domains: list[tuple[str, bool]] = []
    cur_domain_inc: bool | None = None
    cur_domain_attrs: set[str] = set()
    cur_domain_has_text = False

    def close_frame(tag_name: str) -> None:
        if tag_name == "domain":
            if not cur_domain_has_text:
                raise ValueError("APK <domain> element missing text node")
            if cur_domain_attrs != {"includeSubdomains"} or cur_domain_inc is None:
                raise ValueError("APK <domain> element missing includeSubdomains attribute")

    for raw in tree_str.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        s = raw.strip()
        if s.startswith("N: "):
            continue
        if s.startswith("E: "):
            parts = s.split()
            if len(parts) < 2:
                raise ValueError(f"malformed APK element line: {s!r}")
            tag = parts[1]
            while stack and stack[-1][0] >= indent:
                close_frame(stack.pop()[1])
            parent = stack[-1][1] if stack else None
            if parent is None:
                if root_seen or tag != "network-security-config":
                    raise ValueError(f"unexpected APK root tag <{tag}>")
                root_seen = True
            elif parent == "network-security-config":
                if tag not in ("base-config", "domain-config"):
                    raise ValueError(f"unexpected top-level APK element <{tag}>")
                root_children.append(tag)
            elif parent == "base-config":
                raise ValueError(f"<base-config> in APK must be empty, found <{tag}>")
            elif parent == "domain-config":
                if tag != "domain":
                    raise ValueError(f"unexpected element <{tag}> inside APK <domain-config>")
                cur_domain_inc = None
                cur_domain_attrs = set()
                cur_domain_has_text = False
            else:
                raise ValueError(f"unexpected nested APK element <{tag}> inside <{parent}>")
            stack.append((indent, tag))
        elif s.startswith("A: "):
            while stack and stack[-1][0] >= indent:
                close_frame(stack.pop()[1])
            if not stack:
                raise ValueError(f"attribute outside element: {s}")
            cur_tag = stack[-1][1]
            if "=" not in s[3:]:
                raise ValueError(f"malformed APK attribute line: {s}")
            lhs, rhs = s[3:].split("=", 1)
            attr_name = lhs.split("(")[0].strip()
            if cur_tag == "base-config":
                if attr_name != "cleartextTrafficPermitted" or base_clear is not None:
                    raise ValueError(f"unexpected APK <base-config> attribute {attr_name}")
                base_clear = _parse_aapt2_bool(rhs, "<base-config cleartextTrafficPermitted>")
            elif cur_tag == "domain-config":
                if attr_name != "cleartextTrafficPermitted" or dom_clear is not None:
                    raise ValueError(f"unexpected APK <domain-config> attribute {attr_name}")
                dom_clear = _parse_aapt2_bool(rhs, "<domain-config cleartextTrafficPermitted>")
            elif cur_tag == "domain":
                if attr_name != "includeSubdomains" or attr_name in cur_domain_attrs:
                    raise ValueError(f"unexpected APK <domain> attribute {attr_name}")
                cur_domain_attrs.add(attr_name)
                cur_domain_inc = _parse_aapt2_bool(rhs, "<domain includeSubdomains>")
            else:
                raise ValueError(f"unexpected attribute {attr_name} on <{cur_tag}>")
        elif s.startswith("T: "):
            while stack and stack[-1][0] >= indent:
                close_frame(stack.pop()[1])
            if not stack or stack[-1][1] != "domain":
                raise ValueError(f"unexpected text node outside <domain>: {s}")
            if cur_domain_has_text:
                raise ValueError(f"duplicate text node inside <domain>: {s}")
            m = re.fullmatch(r"T:\s+'([^']+)'(?:\s+\(line=\d+\))?", s)
            if not m:
                raise ValueError(f"unparsed domain text line: {s}")
            host = m.group(1)
            _validate_nsc_domain_host(host, "APK xmltree")
            if cur_domain_attrs != {"includeSubdomains"} or cur_domain_inc is None:
                raise ValueError(f"missing includeSubdomains on domain {host}")
            cur_domain_has_text = True
            apk_domains.append((host, cur_domain_inc))
        else:
            raise ValueError(f"unexpected xmltree line in APK network_security_config: {s!r}")
    while stack:
        close_frame(stack.pop()[1])
    if root_children != ["base-config", "domain-config"]:
        raise ValueError(f"expected APK root children [base-config, domain-config], got {root_children}")
    if base_clear is not False:
        raise ValueError(f"unexpected APK base-config cleartext={base_clear}")
    if dom_clear is not True:
        raise ValueError(f"unexpected APK domain-config cleartext={dom_clear}")
    if not apk_domains:
        raise ValueError("APK <domain-config> contains no <domain> entries")
    if apk_domains != expected_domains:
        raise ValueError(f"APK domain policy mismatch: apk={len(apk_domains)} expected={len(expected_domains)}")


def inject_xmltree_child(tree_text: str, parent_tag: str, child_tag: str) -> str:
    """Inject a synthetic child element into aapt2 dump xmltree output using derived indentation."""
    lines = tree_text.splitlines()
    parent_idx: int | None = None
    parent_indent: int | None = None
    pattern = re.compile(rf"^(\s*)E:\s+{re.escape(parent_tag)}(?:\s|$)")
    for idx, line in enumerate(lines):
        m = pattern.match(line)
        if m:
            parent_idx = idx
            parent_indent = len(m.group(1))
            break
    if parent_idx is None or parent_indent is None:
        raise AssertionError(f"APK negative test setup failed: missing E: {parent_tag}")
    insert_idx = parent_idx + 1
    child_elem_indent: int | None = None
    first_child_indent: int | None = None
    while insert_idx < len(lines):
        cur = lines[insert_idx]
        if not cur.strip():
            insert_idx += 1
            continue
        cur_indent = len(cur) - len(cur.lstrip(" "))
        if cur_indent <= parent_indent:
            break
        if first_child_indent is None:
            first_child_indent = cur_indent
        if cur.lstrip(" ").startswith("E: ") and (child_elem_indent is None or cur_indent < child_elem_indent):
            child_elem_indent = cur_indent
        insert_idx += 1
    child_indent = (
        child_elem_indent
        if child_elem_indent is not None
        else (first_child_indent if first_child_indent is not None else parent_indent + 2)
    )
    lines.insert(insert_idx, f"{' ' * child_indent}E: {child_tag} (line=999)")
    mutated = "\n".join(lines) + "\n"
    if mutated == tree_text:
        raise AssertionError(f"APK negative test setup failed: injecting {child_tag} under {parent_tag} was a no-op")
    return mutated


def expect_reject(label: str, fn) -> None:
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(f"negative self-test failed: {label} was unexpectedly accepted")


def _sub_once(text: str, pattern: str, replacement: str, label: str) -> str:
    mutated, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise AssertionError(f"negative self-test setup failed ({label}): pattern {pattern!r} matched {count} times")
    return mutated


_FIXTURE_RUST = """
fn load(env: &mut Env<'_>, context: &JObject<'_>) -> jni::errors::Result<()> {
    let class_loader = env
        .call_method(
            context,
            jni_str!("getClassLoader"),
            jni_sig!(() -> java.lang.ClassLoader),
            &[],
        )?
        .l()?;
    let class_name = env.new_string("com.nllewellyn.nts.AndroidCertVerifier")?;
    let loaded = env
        .call_method(
            &class_loader,
            jni_str!("loadClass"),
            jni_sig!((java.lang.String) -> java.lang.Class),
            &[JValue::from(&class_name)],
        )?
        .l()?;
    let class = env.cast_local::<JClass>(loaded)?;
    let _ = env.call_static_method(
        &class,
        jni_str!("isAvailable"),
        jni_sig!(() -> jboolean),
        &[],
    )?;
    let _ = env.call_static_method(
        &class,
        jni_str!("verifyCertificateChain"),
        jni_sig!((java.lang.String, byte[], jlong, jlong, byte[][]) -> java.lang.String),
        &[],
    )?;
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_nllewellyn_nts_PlatformInit_nativeInit<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    context: JObject<'local>,
) -> jboolean {
    0
}
"""

_FIXTURE_KT = """
package com.nllewellyn.nts

import android.content.Context

object PlatformInit {
    @JvmStatic
    private external fun nativeInit(context: Context): Boolean
}
"""

_FIXTURE_PUBSPEC = """
flutter:
  plugin:
    platforms:
      android:
        package: com.nllewellyn.nts
        pluginClass: NtsPlugin
"""

_FIXTURE_RULES = """
-keep class com.nllewellyn.nts.PlatformInit {
    private static native boolean nativeInit(android.content.Context);
}
-keep class com.nllewellyn.nts.AndroidCertVerifier {
    public static boolean isAvailable();
    public static java.lang.String verifyCertificateChain(java.lang.String, byte[], long, long, byte[][]);
}
-keep class com.nllewellyn.nts.NtsPlugin { *; }
"""


def run_rules_negative_tests() -> int:
    """Prove parser & rule validation accept harmless edits and reject contract drift.

    Uses a self-contained canonical fixture so harmless formatting, comment,
    trailing-comma, or unused-identifier edits in live repo sources can never
    cause self-test setup failures.
    """
    base_contract = parse_rust_jni_contract(_FIXTURE_RUST, _FIXTURE_KT, _FIXTURE_PUBSPEC)
    validate_bootstrap_calls(base_contract)
    validate_consumer_rules(base_contract, _FIXTURE_RULES)

    # Positive resilience check: harmless inline comments, renamed unused params,
    # and Kotlin trailing commas preserve the exact parsed contract.
    harmless_rust = (
        "// jlong, jlong\n"
        + _FIXTURE_RUST.replace(
            'jni_str!("verifyCertificateChain")',
            'jni_str!(/* keep */ "verifyCertificateChain")',
            1,
        )
        .replace("_class: JClass<'local>", "cls: JClass<'local>", 1)
        .replace(
            "#[unsafe(no_mangle)]\n",
            '#[unsafe(no_mangle)]\n#[doc = "returns [B]"]\n',
            1,
        )
        + '\nfn log_noise() {\n'
        + '    let _a = "failed .call_method(x) and .call_static_method(y) env.new_string(\\"com.fake.Other\\") /* ok */";\n'
        + '    let _b = r#"env.call_method(z) #[no_mangle] pub extern "system" fn Java_fake_A_b() {}"#;\n'
        + '    let _c = cr#"env.call_static_method(w)"#;\n'
        + "    let _d = ('\"', ')', b'\\x22', '\\u{29}');\n"
        + "}\n"
    )
    harmless_kt = (
        _FIXTURE_KT.replace("nativeInit(context: Context)", "nativeInit(context: Context,)", 1)
        + '\nprivate const val NOISE = """external fun fake(x: Int): Boolean""""\n'
    )
    harmless_rules = "# public static java.lang.String verifyCertificateChain(java.lang.String, byte[], long, long, byte[][]);\n" + _FIXTURE_RULES
    harmless_contract = parse_rust_jni_contract(harmless_rust, harmless_kt, _FIXTURE_PUBSPEC)
    if harmless_contract != base_contract:
        raise AssertionError(f"harmless edits altered parsed contract: {harmless_contract} != {base_contract}")
    validate_bootstrap_calls(harmless_contract)
    validate_consumer_rules(harmless_contract, harmless_rules)

    # 1. Renamed static method in Rust (`verifyCertificateChain` -> `verifyCertRenamed`).
    rust_renamed = _sub_once(_FIXTURE_RUST, r'jni_str!\("verifyCertificateChain"\)', 'jni_str!("verifyCertRenamed")', "rust rename")
    expect_reject(
        "renamed static method in android_init.rs",
        lambda: validate_consumer_rules(parse_rust_jni_contract(rust_renamed, _FIXTURE_KT, _FIXTURE_PUBSPEC), _FIXTURE_RULES),
    )

    # 2. Mutated JNI parameter type in Rust (`jlong, jlong` -> `jint, jlong`).
    rust_sig = _sub_once(_FIXTURE_RUST, r"jlong,\s*jlong", "jint, jlong", "rust param type")
    expect_reject(
        "changed parameter type in android_init.rs",
        lambda: validate_consumer_rules(parse_rust_jni_contract(rust_sig, _FIXTURE_KT, _FIXTURE_PUBSPEC), _FIXTURE_RULES),
    )

    # 3. Renamed Rust JNI export (`pub extern "system" fn Java_com_nllewellyn_nts_PlatformInit_nativeInit`).
    rust_export = _sub_once(
        _FIXTURE_RUST,
        r'(pub\s+extern\s+"system"\s+fn\s+)Java_com_nllewellyn_nts_PlatformInit_nativeInit',
        r"\1Java_com_nllewellyn_nts_PlatformInit_nativeInitRenamed",
        "rust export rename",
    )
    expect_reject(
        "renamed Java_* export in android_init.rs",
        lambda: parse_rust_jni_contract(rust_export, _FIXTURE_KT, _FIXTURE_PUBSPEC),
    )

    # 4. Incompatible Rust native argument type (`context: JObject<'local>` -> `context: jboolean`).
    rust_bad_arg = _sub_once(_FIXTURE_RUST, r"(context\s*:\s*)JObject<[^>]+>", r"\1jboolean", "rust native arg type")
    expect_reject(
        "incompatible Rust native argument type (jboolean vs Context)",
        lambda: parse_rust_jni_contract(rust_bad_arg, _FIXTURE_KT, _FIXTURE_PUBSPEC),
    )

    # 5. Incompatible Rust JNI envelope parameter type (`_class: JClass<'local>` -> `_class: f64`).
    rust_bad_env = _sub_once(_FIXTURE_RUST, r"(_class\s*:\s*)JClass<[^>]+>", r"\1f64", "rust envelope class type")
    expect_reject(
        "incompatible Rust JNI envelope parameter type (_class: f64)",
        lambda: parse_rust_jni_contract(rust_bad_env, _FIXTURE_KT, _FIXTURE_PUBSPEC),
    )

    # 6. Drifted Rust `loadClass` return descriptor (`java.lang.Class` -> `java.lang.ClassLoader`).
    rust_bad_load_cls = _sub_once(
        _FIXTURE_RUST,
        r"(jni_sig!\s*\(\s*\(\s*java\.lang\.String\s*\)\s*->\s*)java\.lang\.Class\b",
        r"\1java.lang.ClassLoader",
        "rust loadClass return descriptor",
    )
    expect_reject(
        "drifted loadClass return descriptor in android_init.rs",
        lambda: validate_bootstrap_calls(parse_rust_jni_contract(rust_bad_load_cls, _FIXTURE_KT, _FIXTURE_PUBSPEC)),
    )

    # 7. Drifted Rust `getClassLoader` method name.
    rust_bad_get_cl = _sub_once(
        _FIXTURE_RUST,
        r'jni_str!\s*\(\s*"getClassLoader"\s*\)',
        'jni_str!("getClassLoaderBroken")',
        "rust getClassLoader name",
    )
    expect_reject(
        "drifted getClassLoader name in android_init.rs",
        lambda: validate_bootstrap_calls(parse_rust_jni_contract(rust_bad_get_cl, _FIXTURE_KT, _FIXTURE_PUBSPEC)),
    )

    # 8. Changed Kotlin external fun parameter type in PlatformInit.kt.
    kt_bad_param = _sub_once(
        _FIXTURE_KT,
        r"(external\s+fun\s+nativeInit\(\s*context:\s*)Context\)",
        r"\1String)",
        "kt param",
    )
    expect_reject(
        "changed PlatformInit.kt external fun parameter type",
        lambda: validate_consumer_rules(parse_rust_jni_contract(_FIXTURE_RUST, kt_bad_param, _FIXTURE_PUBSPEC), _FIXTURE_RULES),
    )

    # 9. Dropped verifyCertificateChain keep member in consumer-rules.pro.
    rules_drop_verify = _sub_once(
        _FIXTURE_RULES,
        r"^[ \t]*public static java\.lang\.String verifyCertificateChain[^\n]*\n?",
        "",
        "drop verify keep",
    )
    expect_reject(
        "removed verifyCertificateChain rule in consumer-rules.pro",
        lambda: validate_consumer_rules(base_contract, rules_drop_verify),
    )

    # 10. Mutated parameter type in consumer-rules.pro (`byte[][]` -> `byte[]`).
    rules_bad_sig = _sub_once(
        _FIXTURE_RULES,
        r"(verifyCertificateChain\([^\n]*?)byte\[\]\[\]",
        r"\1byte[]",
        "rules param type",
    )
    expect_reject(
        "changed signature in consumer-rules.pro",
        lambda: validate_consumer_rules(base_contract, rules_bad_sig),
    )

    # 11. Commented-out verifyCertificateChain keep rule in consumer-rules.pro.
    rules_commented = _sub_once(
        _FIXTURE_RULES,
        r"^([ \t]*)(public static java\.lang\.String verifyCertificateChain)",
        r"\1# \2",
        "commented keep rule",
    )
    expect_reject(
        "commented-out keep rule in consumer-rules.pro",
        lambda: validate_consumer_rules(base_contract, rules_commented),
    )

    # 12. Removed PlatformInit -keep block in consumer-rules.pro.
    rules_no_pi = _sub_once(_FIXTURE_RULES, r"-keep\s+class\s+com\.nllewellyn\.nts\.PlatformInit\s*\{[^}]*\}", "", "drop PlatformInit")
    expect_reject(
        "removed PlatformInit block in consumer-rules.pro",
        lambda: validate_consumer_rules(base_contract, rules_no_pi),
    )

    # 13. Nullable Kotlin primitive return (`Boolean?`) vs Rust unboxed `jboolean`.
    kt_nullable_ret = _sub_once(
        _FIXTURE_KT,
        r"(external\s+fun\s+nativeInit\([^)]*\)\s*:\s*)Boolean\b",
        r"\1Boolean?",
        "kt nullable Boolean return",
    )
    expect_reject(
        "nullable Kotlin primitive return (Boolean? vs jboolean)",
        lambda: parse_rust_jni_contract(_FIXTURE_RUST, kt_nullable_ret, _FIXTURE_PUBSPEC),
    )

    # 14. Boxed Kotlin primitive array (`Array<Byte>`) vs Rust `JByteArray` (while `ByteArray` stays `[B`).
    rust_byte_arr = _sub_once(_FIXTURE_RUST, r"context:\s*JObject<'local>", "data: JByteArray<'local>", "rust JByteArray")
    kt_boxed_arr = _sub_once(_FIXTURE_KT, r"context:\s*Context", "data: Array<Byte>", "kt Array<Byte>")
    expect_reject(
        "boxed Kotlin Array<Byte> vs Rust JByteArray",
        lambda: parse_rust_jni_contract(rust_byte_arr, kt_boxed_arr, _FIXTURE_PUBSPEC),
    )
    # Positive check: `ByteArray` and `ByteArray?` keep unboxed `[B`, and boxed descriptors map accurately.
    kt_prim_arr = _sub_once(_FIXTURE_KT, r"context:\s*Context", "data: ByteArray", "kt ByteArray")
    byte_arr_contract = parse_rust_jni_contract(rust_byte_arr, kt_prim_arr, _FIXTURE_PUBSPEC)
    if byte_arr_contract.native_exports[0].jni_descriptor != "([B)Z":
        raise AssertionError(f"ByteArray descriptor mismatch: {byte_arr_contract.native_exports[0].jni_descriptor}")
    kt_types_sample = (
        "package com.example\n"
        "object Sample {\n"
        "    external fun f(a: Boolean?, b: Array<Byte>, c: Array<ByteArray>, d: ByteArray?, e: Unit): Unit?\n"
        "}\n"
    )
    sample_desc = parse_kotlin_external_methods(kt_types_sample)[("com.example.Sample", "f")][1]
    expected_sample_desc = "(Ljava/lang/Boolean;[Ljava/lang/Byte;[[B[BLkotlin/Unit;)Lkotlin/Unit;"
    if sample_desc != expected_sample_desc:
        raise AssertionError(f"Kotlin boxed descriptor mismatch: got {sample_desc!r}, expected {expected_sample_desc!r}")

    # 15. Conditional `-if` before verifier `-keep` block (e.g. example-only class guard).
    rules_if_cond = _sub_once(
        _FIXTURE_RULES,
        r"(-keep\s+class\s+com\.nllewellyn\.nts\.AndroidCertVerifier)",
        r"-if class com.nts.example.MainActivity\n\1",
        "conditional -if keep",
    )
    expect_reject(
        "conditional -if keep on AndroidCertVerifier in consumer-rules.pro",
        lambda: validate_consumer_rules(base_contract, rules_if_cond),
    )

    # 16. Conditional `-if ... { ... }` block before verifier `-keep` block.
    rules_if_block = _sub_once(
        _FIXTURE_RULES,
        r"(-keep\s+class\s+com\.nllewellyn\.nts\.AndroidCertVerifier)",
        r"-if class com.nts.example.MainActivity {\n    void onCreate(android.os.Bundle);\n}\n\1",
        "conditional -if block keep",
    )
    expect_reject(
        "conditional -if { ... } keep on AndroidCertVerifier in consumer-rules.pro",
        lambda: validate_consumer_rules(base_contract, rules_if_block),
    )

    # 17. Weakened `-keep,allowshrinking` on verifier class.
    rules_allowshrink = _sub_once(
        _FIXTURE_RULES,
        r"-keep(\s+class\s+com\.nllewellyn\.nts\.AndroidCertVerifier)",
        r"-keep,allowshrinking\1",
        "allowshrinking keep",
    )
    expect_reject(
        "weakened -keep,allowshrinking on AndroidCertVerifier in consumer-rules.pro",
        lambda: validate_consumer_rules(base_contract, rules_allowshrink),
    )

    return 17


def _resolve_nm_tool(explicit_nm: str | None) -> str:
    if explicit_nm:
        return explicit_nm
    search_roots: list[str] = []
    for env_key in ("ANDROID_NDK_HOME", "ANDROID_NDK_LATEST_HOME", "ANDROID_NDK_ROOT"):
        val = os.environ.get(env_key)
        if val and os.path.isdir(val):
            search_roots.append(val)
    for sdk_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk = os.environ.get(sdk_key)
        if sdk and os.path.isdir(os.path.join(sdk, "ndk")):
            search_roots.append(os.path.join(sdk, "ndk"))
    for base in search_roots:
        found_candidates: list[str] = []
        for root, _, files in os.walk(base):
            if "llvm-nm" in files:
                cand = os.path.join(root, "llvm-nm")
                if os.access(cand, os.X_OK):
                    found_candidates.append(cand)
        if found_candidates:
            return sorted(found_candidates)[-1]
    for tool in ("llvm-nm", "nm"):
        found = shutil.which(tool)
        if found:
            return found
    raise FileNotFoundError("could not locate llvm-nm or nm to inspect libnts_rust.so dynamic symbols")


def load_contract_from_repo(repo_root: str) -> tuple[AndroidJniContract, str, str, str, str]:
    rust_src = open(os.path.join(repo_root, "rust", "src", "android_init.rs"), encoding="utf-8").read()
    platform_init_kt = open(
        os.path.join(repo_root, "android", "src", "main", "kotlin", "com", "nllewellyn", "nts", "PlatformInit.kt"),
        encoding="utf-8",
    ).read()
    pubspec_text = open(os.path.join(repo_root, "pubspec.yaml"), encoding="utf-8").read()
    rules_text = open(os.path.join(repo_root, "android", "consumer-rules.pro"), encoding="utf-8").read()
    contract = parse_rust_jni_contract(rust_src, platform_init_kt, pubspec_text)
    return contract, rust_src, platform_init_kt, pubspec_text, rules_text


def cmd_emit_jni_spec(args: argparse.Namespace) -> int:
    contract, _, _, _, _ = load_contract_from_repo(args.repo_root)
    payload = {
        "verifier_class": contract.verifier_class,
        "plugin_class": contract.plugin_class,
        "bootstrap_calls": [dataclasses.asdict(b) for b in contract.bootstrap_calls],
        "native_exports": [dataclasses.asdict(e) for e in contract.native_exports],
        "static_methods": [dataclasses.asdict(m) for m in contract.static_methods],
    }
    print(json.dumps(payload, indent=2))
    return 0


def _mutate_dex_method_header(dex_text: str, target_sig: str, transform, label: str) -> str:
    """Mutate the single `.method ... <target_sig>` header line in `apkanalyzer dex code` output."""
    lines = dex_text.splitlines()
    hits = 0
    for idx, line in enumerate(lines):
        tokens = line.strip().split()
        if len(tokens) >= 2 and tokens[0] == ".method" and tokens[-1] == target_sig:
            new_line = transform(tokens)
            if new_line == line:
                raise AssertionError(f"negative self-test setup failed ({label}): header transform was a no-op")
            lines[idx] = new_line
            hits += 1
    if hits != 1:
        raise AssertionError(f"negative self-test setup failed ({label}): matched {hits} headers for {target_sig!r}")
    return "\n".join(lines) + "\n"


def cmd_check_rules(args: argparse.Namespace) -> int:
    contract, _, _, _, rules_text = load_contract_from_repo(args.repo_root)
    validate_bootstrap_calls(contract)
    validate_consumer_rules(contract, rules_text)
    neg_count = run_rules_negative_tests()
    print(
        f"Android JNI rules contract verified: {len(contract.native_exports)} native export(s), "
        f"{len(contract.bootstrap_calls)} bootstrap lookup(s), "
        f"{len(contract.static_methods)} static method(s) on {contract.verifier_class}, "
        f"plugin {contract.plugin_class} ({neg_count} negative self-tests passed)"
    )
    return 0


def cmd_check_apk(args: argparse.Namespace) -> int:
    contract, _, _, _, rules_text = load_contract_from_repo(args.repo_root)
    validate_bootstrap_calls(contract)
    validate_consumer_rules(contract, rules_text)
    rules_neg = run_rules_negative_tests()

    apk_path = args.apk
    apkanalyzer = args.apkanalyzer
    aapt2 = args.aapt2
    nm_tool = _resolve_nm_tool(args.nm)
    src_nsc = os.path.join(args.repo_root, "android", "src", "main", "res", "xml", "network_security_config.xml")

    # 1. Inspect defined DEX classes in the release APK.
    dex_packages = subprocess.check_output([apkanalyzer, "dex", "packages", "--defined-only", apk_path], text=True)
    defined_classes: set[str] = set()
    for line in dex_packages.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0] == "C":
            defined_classes.add(parts[-1])

    # 2. Fetch exact DEX `.method` declarations for every contract class.
    classes_to_inspect = sorted(
        {e.class_name for e in contract.native_exports} | {contract.verifier_class, contract.plugin_class}
    )
    class_dex_code: dict[str, str] = {}
    for cls in classes_to_inspect:
        if cls in defined_classes:
            class_dex_code[cls] = subprocess.check_output(
                [apkanalyzer, "dex", "code", "--class", cls, apk_path],
                text=True,
            )

    validate_dex_contract(contract, defined_classes, class_dex_code)

    # 3. Verify `lib/arm64-v8a/libnts_rust.so` inside the APK exports every Rust JNI symbol.
    with tempfile.TemporaryDirectory(prefix="nts-apk-jni-") as tmpdir:
        so_path = os.path.join(tmpdir, "libnts_rust.so")
        with zipfile.ZipFile(apk_path) as zf:
            if args.native_lib not in zf.namelist():
                raise ValueError(f"missing {args.native_lib} inside {apk_path}")
            with zf.open(args.native_lib) as src_f, open(so_path, "wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)
        nm_output = subprocess.check_output([nm_tool, "-D", "--defined-only", so_path], text=True)
    validate_elf_jni_exports(contract, nm_output)

    # 4. Verify merged manifest `android:networkSecurityConfig` & 1:1 xmltree parity across all config variants.
    manifest_str = subprocess.check_output([apkanalyzer, "manifest", "print", apk_path], text=True)
    resources_str = subprocess.check_output([aapt2, "dump", "resources", apk_path], text=True)
    resolved_files = resolve_manifest_nsc_files(manifest_str, resources_str)
    expected_domains = parse_source_nsc_domains(src_nsc)
    tree_str = ""
    for rf in resolved_files:
        rf_tree = subprocess.check_output([aapt2, "dump", "xmltree", apk_path, "--file", rf], text=True)
        validate_apk_xmltree(rf_tree, expected_domains)
        if not tree_str:
            tree_str = rf_tree

    # 5. Negative & positive self-tests for DEX contract, R8 guard, ELF export, and manifest/xmltree.
    dex_neg = 0

    # 5a. Unminified APK guard (internal RevocationCheck left un-obfuscated) + stray AAR class guard.
    expect_reject(
        "unminified APK leaving RevocationCheck un-obfuscated",
        lambda: validate_dex_contract(
            contract,
            defined_classes | {"com.nllewellyn.nts.RevocationCheck"},
            class_dex_code,
        ),
    )
    expect_reject(
        "stray org.rustls.platformverifier.* AAR class in DEX",
        lambda: validate_dex_contract(
            contract,
            defined_classes | {"org.rustls.platformverifier.SomeAarHelper"},
            class_dex_code,
        ),
    )
    dex_neg += 2

    # 5b. Renamed verifier static method in DEX (derived dynamically from contract).
    target_sm = contract.static_methods[-1]
    target_sm_sig = f"{target_sm.method_name}{target_sm.jni_descriptor}"
    existing_sm_names = {m.method_name for m in contract.static_methods}
    mut_name = "a"
    while mut_name in existing_sm_names:
        mut_name += "_mut"
    mut_rename = dict(class_dex_code)
    mut_rename[contract.verifier_class] = _mutate_dex_method_header(
        class_dex_code[contract.verifier_class],
        target_sm_sig,
        lambda toks: " ".join([*toks[:-1], f"{mut_name}{target_sm.jni_descriptor}"]),
        "dex rename verifier static method",
    )
    expect_reject(
        f"R8-obfuscated {target_sm.method_name} in DEX",
        lambda: validate_dex_contract(contract, defined_classes, mut_rename),
    )
    dex_neg += 1

    # 5c. Changed descriptor on verifier static method in DEX.
    existing_sm_descs = {m.jni_descriptor for m in contract.static_methods if m.method_name == target_sm.method_name}
    mut_desc = "(I)V"
    while mut_desc in existing_sm_descs:
        mut_desc = mut_desc[:-2] + "I)V"
    mut_sig = dict(class_dex_code)
    mut_sig[contract.verifier_class] = _mutate_dex_method_header(
        class_dex_code[contract.verifier_class],
        target_sm_sig,
        lambda toks: " ".join([*toks[:-1], f"{target_sm.method_name}{mut_desc}"]),
        "dex changed verifier descriptor",
    )
    expect_reject(
        f"changed {target_sm.method_name} DEX descriptor",
        lambda: validate_dex_contract(contract, defined_classes, mut_sig),
    )
    dex_neg += 1

    # 5d. Missing `static` modifier on verifier static method in DEX.
    first_sm = contract.static_methods[0]
    first_sm_sig = f"{first_sm.method_name}{first_sm.jni_descriptor}"
    mut_nonstatic = dict(class_dex_code)
    mut_nonstatic[contract.verifier_class] = _mutate_dex_method_header(
        class_dex_code[contract.verifier_class],
        first_sm_sig,
        lambda toks: " ".join([t for t in toks[:-1] if t != "static"] + [toks[-1]]),
        "dex non-static verifier method",
    )
    expect_reject(
        f"non-static {first_sm.method_name} in DEX",
        lambda: validate_dex_contract(contract, defined_classes, mut_nonstatic),
    )
    dex_neg += 1

    # 5e. Missing `native` modifier on PlatformInit native export in DEX.
    first_exp = contract.native_exports[0]
    first_exp_sig = f"{first_exp.method_name}{first_exp.jni_descriptor}"
    mut_nonnative = dict(class_dex_code)
    mut_nonnative[first_exp.class_name] = _mutate_dex_method_header(
        class_dex_code[first_exp.class_name],
        first_exp_sig,
        lambda toks: " ".join([t for t in toks[:-1] if t != "native"] + [toks[-1]]),
        "dex non-native export method",
    )
    expect_reject(
        f"non-native {first_exp.method_name} in DEX",
        lambda: validate_dex_contract(contract, defined_classes, mut_nonnative),
    )
    dex_neg += 1

    # 5f. Missing Rust JNI export symbol in libnts_rust.so (token-based filter).
    nm_lines = nm_output.splitlines()
    nm_kept = [
        line
        for line in nm_lines
        if not (len(line.strip().split()) >= 3 and line.strip().split()[2].split("@", 1)[0] == first_exp.symbol)
    ]
    if len(nm_kept) == len(nm_lines):
        raise AssertionError(f"negative self-test setup failed: symbol {first_exp.symbol} not found in nm output")
    expect_reject(
        "missing Java_* export in libnts_rust.so",
        lambda: validate_elf_jni_exports(contract, "\n".join(nm_kept) + "\n"),
    )
    dex_neg += 1

    # 5g. Manifest pointing to a different XML config, qualified alias rejection & multi-qualifier detection.
    alt_manifest = _sub_once(
        manifest_str,
        r'android:networkSecurityConfig="[^"]+"',
        'android:networkSecurityConfig="@ref/0x7f10dead"',
        "alt manifest config",
    )
    alt_resources = (
        resources_str + "\n    resource 0x7f10dead xml/other_config\n      () (file) res/xml/other_config.xml type=XML\n"
    )
    expect_reject(
        "manifest pointing to different config",
        lambda: resolve_manifest_nsc_files(alt_manifest, alt_resources),
    )
    nsc_header_re = r"^([ \t]*)(resource[ \t]+0x[0-9a-fA-F]+[ \t]+xml/network_security_config(?:[ \t]+.*)?)$"
    alias_res = _sub_once(
        resources_str,
        nsc_header_re,
        r"\1\2\n\1  (v28) @xml/other_config",
        "qualified alias nsc resource",
    )
    expect_reject(
        "qualified resource alias under xml/network_security_config",
        lambda: resolve_manifest_nsc_files(manifest_str, alias_res),
    )
    multi_res = _sub_once(
        resources_str,
        nsc_header_re,
        r"\1\2\n\1  (v24) (file) res/xml/nsc_v24_override.xml type=XML",
        "multi-qualifier nsc resource",
    )
    multi_resolved = resolve_manifest_nsc_files(manifest_str, multi_res)
    expected_multi = ["res/xml/nsc_v24_override.xml", *resolved_files]
    if multi_resolved != expected_multi:
        raise AssertionError(
            f"multi-qualifier resource self-test failed: expected {expected_multi}, got {multi_resolved}"
        )
    dex_neg += 2

    # 5h-5k. Unpinned APK trust-anchors / debug-overrides elements + invalid boolean + positive typed-bool/false parity.
    expect_reject(
        "APK base-config with trust-anchors",
        lambda: validate_apk_xmltree(inject_xmltree_child(tree_str, "base-config", "trust-anchors"), expected_domains),
    )
    expect_reject(
        "APK domain-config with trust-anchors",
        lambda: validate_apk_xmltree(inject_xmltree_child(tree_str, "domain-config", "trust-anchors"), expected_domains),
    )
    expect_reject(
        "APK top-level debug-overrides",
        lambda: validate_apk_xmltree(
            inject_xmltree_child(tree_str, "network-security-config", "debug-overrides"),
            expected_domains,
        ),
    )
    bad_bool_tree = (
        "E: network-security-config (line=2)\n"
        "    E: base-config (line=3)\n"
        "      A: cleartextTrafficPermitted=false\n"
        "    E: domain-config (line=4)\n"
        "      A: cleartextTrafficPermitted=true\n"
        "        E: domain (line=5)\n"
        "          A: includeSubdomains=notabool\n"
        "            T: 'crl.example.test'\n"
    )
    expect_reject(
        "APK domain with invalid boolean includeSubdomains",
        lambda: validate_apk_xmltree(bad_bool_tree, [("crl.example.test", False)]),
    )
    # Positive check: typed aapt2 booleans & includeSubdomains="false" match faithfully.
    typed_false_tree = (
        "E: network-security-config (line=2)\n"
        "    E: base-config (line=3)\n"
        "      A: cleartextTrafficPermitted=(type 0x12)0x0\n"
        "    E: domain-config (line=4)\n"
        "      A: cleartextTrafficPermitted=(type 0x12)0xffffffff\n"
        "        E: domain (line=5)\n"
        "          A: includeSubdomains=(type 0x12)0x0\n"
        "            T: 'crl.example.test'\n"
    )
    validate_apk_xmltree(typed_false_tree, [("crl.example.test", False)])
    dex_neg += 4

    # 5l-5p. Malformed policy domain rejections in APK xmltree and source XML.
    empty_domain_tree = (
        "E: network-security-config (line=2)\n"
        "    E: base-config (line=3)\n"
        "      A: cleartextTrafficPermitted=false\n"
        "    E: domain-config (line=4)\n"
        "      A: cleartextTrafficPermitted=true\n"
        "        E: domain (line=5)\n"
        "          A: includeSubdomains=true\n"
        "        E: domain (line=6)\n"
        "          A: includeSubdomains=true\n"
        "            T: 'crl.example.test'\n"
    )
    expect_reject(
        "empty APK <domain> element without text node",
        lambda: validate_apk_xmltree(empty_domain_tree, [("crl.example.test", True)]),
    )
    trailing_text_tree = typed_false_tree.replace("T: 'crl.example.test'", "T: 'crl.example.test' extra", 1)
    expect_reject(
        "APK <domain> text line with trailing content",
        lambda: validate_apk_xmltree(trailing_text_tree, [("crl.example.test", False)]),
    )
    wildcard_domain_tree = typed_false_tree.replace("T: 'crl.example.test'", "T: '*.example.test'", 1)
    expect_reject(
        "APK <domain> with malformed wildcard hostname",
        lambda: validate_apk_xmltree(wildcard_domain_tree, [("*.example.test", False)]),
    )
    sibling_text_tree = (
        typed_false_tree
        + "        T: 'stray.example.test'\n"
    )
    expect_reject(
        "stray T: text node outside <domain> at sibling indent",
        lambda: validate_apk_xmltree(sibling_text_tree, [("crl.example.test", False)]),
    )
    bad_source_xml = (
        "<network-security-config>"
        '<base-config cleartextTrafficPermitted="false"/>'
        '<domain-config cleartextTrafficPermitted="true">'
        '<domain includeSubdomains="true">  </domain>'
        "</domain-config>"
        "</network-security-config>"
    )
    expect_reject(
        "source XML <domain> with empty/whitespace hostname",
        lambda: parse_source_nsc_domains_str(bad_source_xml),
    )
    dex_neg += 5

    print(
        f"Release APK JNI, R8 & policy verified: {args.native_lib} exports {contract.native_exports[0].symbol}, "
        f"{len(contract.static_methods)} verifier methods + nativeInit + {contract.plugin_class} kept after R8, "
        f"manifest -> {', '.join(resolved_files)} ({len(expected_domains)} CRL domains 1:1), "
        f"{rules_neg} rules + {dex_neg} APK negative self-tests passed"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Android JNI contract, R8 keep rules, and release APK.")
    parser.add_argument(
        "--repo-root",
        default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        help="Repository root directory (defaults to parent of tool/)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("emit-jni-spec", help="Emit extracted Rust JNI contract as JSON")
    sub.add_parser("check-rules", help="Validate Rust/Kotlin JNI contract against android/consumer-rules.pro")

    apk_p = sub.add_parser("check-apk", help="Validate R8-minified release APK DEX, native JNI exports, and NSC policy")
    apk_p.add_argument("--apk", required=True, help="Path to the R8-minified release APK")
    apk_p.add_argument("--apkanalyzer", required=True, help="Path to apkanalyzer binary")
    apk_p.add_argument("--aapt2", required=True, help="Path to aapt2 binary")
    apk_p.add_argument("--nm", default=None, help="Path to llvm-nm or nm binary (auto-detected if omitted)")
    apk_p.add_argument("--native-lib", default="lib/arm64-v8a/libnts_rust.so", help="Native library path inside APK")

    args = parser.parse_args()
    if args.cmd == "emit-jni-spec":
        return cmd_emit_jni_spec(args)
    if args.cmd == "check-rules":
        return cmd_check_rules(args)
    if args.cmd == "check-apk":
        return cmd_check_apk(args)
    raise AssertionError(f"unhandled subcommand: {args.cmd}")


if __name__ == "__main__":
    sys.exit(main())
