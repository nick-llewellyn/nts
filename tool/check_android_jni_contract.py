#!/usr/bin/env python3
"""Enforce the Android JNI contract, R8 keep rules, XML policy, and release APK invariants.

Single-source-of-truth verifier for the Android JNI boundary:
  1. Parses `rust/src/android_init.rs` (comment- and literal-masked) to extract:
     - exported `#[unsafe(no_mangle)] pub extern "system" fn Java_*` symbols,
     - the class loaded via `loadClass(...)`, and
     - every `call_static_method(..., jni_str!(...), jni_sig!(...), ...)` call.
  2. Cross-checks `android/src/main/kotlin/.../PlatformInit.kt` for `external fun`
     parameter/return types matching each Rust `Java_*` export, and parses
     `pubspec.yaml` for the Flutter Android `pluginClass`.
  3. Validates `android/consumer-rules.pro` against the extracted contract
     (`check-rules`).
  4. Validates `android/src/main/AndroidManifest.xml` and the pinned
     `android/src/main/res/xml/network_security_config.xml` domain policy
     (`check-xml`).
  5. Emits the extracted contract as JSON (`emit-jni-spec`) so
     `tool/test_android_kgp_gate.sh --test-startup` executes the real JVM JNI
     `GetStaticMethodID` lookups and calls directly from `rust/src/android_init.rs`.
  6. Validates an R8-minified release APK (`check-apk`):
     - proves R8 minification actually ran (internal `RevocationCheck` is not
       left un-obfuscated),
     - verifies every contract class and exact `.method` modifiers + JNI
       descriptor survived R8 in the APK DEX (`apkanalyzer dex code`),
     - verifies `lib/arm64-v8a/libnts_rust.so` exports every Rust `Java_*`
       JNI symbol as a defined dynamic symbol,
     - verifies `org.rustls.platformverifier.CertificateVerifier` is absent, and
     - resolves the merged manifest's `android:networkSecurityConfig` resource
       and checks 1-to-1 structure and domain parity against the pinned source XML.

Unit and negative self-tests live in `tool/test_check_android_jni_contract.py`.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import dataclasses
import hashlib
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
EXPECTED_DOMAIN_COUNT = 393
EXPECTED_DOMAIN_SHA256 = "3b5522a7ef21290eb14d4375d6890fc45c35e2cd3af9741f6eda87b01d571154"
REQUIRED_SPOT_DOMAINS = (
    "c.pki.goog",
    "crl.buypass.no",
    "crl.certigna.fr",
    "crl.ssl.com",
    "crl3.digicert.com",
    "e384-dvtlsca2026-crl.e-szigno.hu",
    "x1.c.lencr.org",
)

_JNI_SIG_PRIMITIVES: dict[str, tuple[str, str]] = {
    "jboolean": ("Z", "boolean"),
    "boolean": ("Z", "boolean"),
    "jbyte": ("B", "byte"),
    "byte": ("B", "byte"),
    "jint": ("I", "int"),
    "int": ("I", "int"),
    "jlong": ("J", "long"),
    "long": ("J", "long"),
    "void": ("V", "void"),
    "()": ("V", "void"),
}

_KOTLIN_TYPES: dict[str, tuple[str, str]] = {
    "Boolean": ("Z", "boolean"),
    "Int": ("I", "int"),
    "Long": ("J", "long"),
    "ByteArray": ("[B", "byte[]"),
    "String": ("Ljava/lang/String;", "java.lang.String"),
}
_KOTLIN_PRIMITIVES = frozenset(
    {"Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double", "Unit"}
)

_RUST_RETURN_TYPES: dict[str, tuple[str, str, str]] = {
    "()": ("V", "void", "void"),
    "jboolean": ("Z", "boolean", "jboolean"),
    "jint": ("I", "int", "jint"),
    "jlong": ("J", "long", "jlong"),
}

_RUST_ARG_TYPES: dict[str, tuple[str, Callable[[str], bool]]] = {
    "jboolean": ("jboolean", lambda d: d == "Z"),
    "jint": ("jint", lambda d: d == "I"),
    "jlong": ("jlong", lambda d: d == "J"),
    "JObject": ("jobject", lambda d: d.startswith("L") and d.endswith(";")),
    "jobject": ("jobject", lambda d: d.startswith("L") and d.endswith(";")),
    "JByteArray": ("jbyteArray", lambda d: d == "[B"),
    "jbyteArray": ("jbyteArray", lambda d: d == "[B"),
}

_FQDN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+")
_CHAR_LIT_RE = re.compile(
    r"'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F_]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.))'"
)
_RUST_STR_ARG_RE = r'(?<![A-Za-z0-9_])(?:r#*)?"([^"]*)"#*'
_NSC_DOMAIN_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


@dataclasses.dataclass(frozen=True)
class KotlinExternalMethod:
    visibility: str
    param_descs: tuple[str, ...]
    ret_desc: str
    ret_java: str
    param_javas: tuple[str, ...]

    @property
    def jni_descriptor(self) -> str:
        return f"({''.join(self.param_descs)}){self.ret_desc}"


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


def _blank_preserving_newlines(segment: str) -> str:
    return "".join("\n" if c == "\n" else " " for c in segment)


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
    closer = '"' + ("#" * hashes)
    close_q = src.find(closer, open_q + 1)
    if close_q < 0:
        raise ValueError("unclosed raw string literal")
    return open_q, close_q, close_q + len(closer)


def _scan_kotlin_raw_string(src: str, i: int) -> int | None:
    """If src[i:] starts a Kotlin triple-quoted string, return its end offset."""
    if src[i : i + 3] != '"""':
        return None
    n = len(src)
    end = src.find('"""', i + 3)
    if end < 0:
        raise ValueError("unclosed Kotlin raw string literal")
    # Kotlin ends a raw string at the LAST three quotes of a run of 3+ quotes.
    while end + 3 < n and src[end + 3] == '"':
        end += 1
    return end + 3


def mask_comments_and_literals(src: str, *, rust_raw_strings: bool) -> str:
    """Blank comments, char literals, and string interiors in one offset-preserving pass.

    String literals keep their outer `"` delimiters (and Rust raw-string `r#*`
    delimiters) so callers can match string-literal syntax on the masked text
    while slicing literal contents directly from `src` at identical offsets.
    """
    out: list[str] = []
    i = 0
    n = len(src)

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            start = i
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            out.append(" " * (i - start))
            continue

        if ch == "/" and nxt == "*":
            start = i
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                raise ValueError("unclosed block comment")
            out.append(_blank_preserving_newlines(src[start:i]))
            continue

        if rust_raw_strings:
            raw_span = _scan_rust_raw_string(src, i)
            if raw_span is not None:
                open_q, close_q, end = raw_span
                out.append(
                    src[i : open_q + 1]
                    + _blank_preserving_newlines(src[open_q + 1 : close_q])
                    + src[close_q:end]
                )
                i = end
                continue
        else:
            kt_end = _scan_kotlin_raw_string(src, i)
            if kt_end is not None:
                out.append(_blank_preserving_newlines(src[i:kt_end]))
                i = kt_end
                continue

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
            out.append('"' + _blank_preserving_newlines(src[start + 1 : i - 1]) + '"')
            continue

        if ch == "'":
            m = _CHAR_LIT_RE.match(src, i)
            if m:
                out.append(_blank_preserving_newlines(m.group(0)))
                i = m.end()
                continue

        out.append(ch)
        i += 1

    masked = "".join(out)
    if len(masked) != len(src):
        raise AssertionError(f"mask_comments_and_literals length drift: {len(masked)} != {len(src)}")
    return masked


def _extract_balanced_parens(masked: str, open_idx: int) -> tuple[str, int]:
    """Given masked[open_idx] == '(', return (inner_text, close_idx)."""
    if masked[open_idx] != "(":
        raise ValueError(f"expected '(' at offset {open_idx}")
    depth = 0
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return masked[open_idx + 1 : i], i
    raise ValueError(f"unbalanced '(' starting at offset {open_idx}")


def _split_top_level(masked: str, sep: str = ",") -> list[str]:
    """Split comment-/literal-masked text on sep outside (), [], {}, and <>."""
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in masked:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        elif ch == sep and depth == 0:
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def jni_sig_type_to_jvm(token: str) -> tuple[str, str]:
    """Convert a jni_sig! type token into (jvm_descriptor, java_type_name)."""
    t = re.sub(r"\s+", "", token)
    if not t:
        raise ValueError("empty JNI signature type")
    dims = 0
    while t.endswith("[]"):
        dims += 1
        t = t[:-2]
    if t in _JNI_SIG_PRIMITIVES:
        desc, java_name = _JNI_SIG_PRIMITIVES[t]
        if dims > 0 and desc == "V":
            raise ValueError(f"void array is invalid: {token!r}")
        return ("[" * dims) + desc, java_name + ("[]" * dims)
    if _FQDN_RE.fullmatch(t):
        desc = "L" + t.replace(".", "/") + ";"
        return ("[" * dims) + desc, t + ("[]" * dims)
    raise ValueError(f"unrecognized jni_sig! type token: {token!r}")


def demangle_jni_symbol(symbol: str) -> tuple[str, str]:
    """Demangle an unescaped, non-overloaded `Java_<pkg>_<Class>_<method>` symbol."""
    if not symbol.startswith("Java_"):
        raise ValueError(f"not a JNI Java_ symbol: {symbol!r}")
    body = symbol[len("Java_") :]
    if "__" in body:
        raise ValueError(f"overloaded JNI symbol not supported: {symbol!r}")
    if re.search(r"_[0-3]", body):
        raise ValueError(f"escaped JNI symbol not supported: {symbol!r}")
    parts = body.split("_")
    if len(parts) < 2 or any(not p for p in parts):
        raise ValueError(f"malformed JNI symbol: {symbol!r}")
    return ".".join(parts[:-1]), parts[-1]


def parse_kotlin_external_methods(
    kotlin_src: str,
) -> dict[tuple[str, str], KotlinExternalMethod]:
    """Parse `external fun` declarations in a Kotlin source file."""
    masked = mask_comments_and_literals(kotlin_src, rust_raw_strings=False)
    pkg_m = re.search(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)", masked, re.M)
    if not pkg_m:
        raise ValueError("Kotlin file missing package declaration")
    pkg = pkg_m.group(1)

    imports: dict[str, str] = {}
    for im in re.finditer(
        r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?",
        masked,
        re.M,
    ):
        fq = im.group(1)
        alias = im.group(2) or fq.rsplit(".", 1)[-1]
        imports[alias] = fq

    cls_m = re.search(r"\b(?:object|class)\s+([A-Za-z_][A-Za-z0-9_]*)", masked)
    if not cls_m:
        raise ValueError("Kotlin file missing object/class declaration")
    fq_class = f"{pkg}.{cls_m.group(1)}"

    def kt_type_to_jvm(raw: str) -> tuple[str, str]:
        t = raw.strip()
        nullable = t.endswith("?")
        if nullable:
            t = t[:-1].rstrip()
            if t.endswith("?"):
                raise ValueError(f"unsupported nullable Kotlin JNI type {raw!r} in {fq_class}")
        resolved = imports.get(t, t)
        if resolved.startswith("kotlin."):
            builtin = resolved[len("kotlin.") :]
            if nullable and builtin in _KOTLIN_PRIMITIVES:
                raise ValueError(f"unsupported nullable Kotlin JNI type {raw!r} in {fq_class}")
            if builtin in _KOTLIN_TYPES:
                return _KOTLIN_TYPES[builtin]
            raise ValueError(f"unsupported Kotlin JNI type {raw!r} in {fq_class}")
        if nullable and resolved in _KOTLIN_PRIMITIVES:
            raise ValueError(f"unsupported nullable Kotlin JNI type {raw!r} in {fq_class}")
        if resolved in _KOTLIN_TYPES:
            return _KOTLIN_TYPES[resolved]
        if _FQDN_RE.fullmatch(resolved):
            return "L" + resolved.replace(".", "/") + ";", resolved
        raise ValueError(f"unsupported Kotlin JNI type {raw!r} in {fq_class}")

    results: dict[tuple[str, str], KotlinExternalMethod] = {}
    for m in re.finditer(
        r"(?:\b(private|public|protected|internal)\s+)?external\s+fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        masked,
    ):
        raw_vis = m.group(1) or "public"
        if raw_vis == "internal":
            raw_vis = "public"
        method_name = m.group(2)
        params_str, close_idx = _extract_balanced_parens(masked, m.end() - 1)
        ret_m = re.match(r"\s*:\s*([A-Za-z0-9_.<>?]+)", masked[close_idx + 1 :])
        ret_raw = ret_m.group(1) if ret_m else "Unit"
        ret_desc, ret_java = kt_type_to_jvm(ret_raw)

        param_descs: list[str] = []
        param_javas: list[str] = []
        for param in _split_top_level(params_str):
            if ":" not in param:
                raise ValueError(f"malformed Kotlin parameter {param!r} in {method_name}")
            pname, ptype = param.split(":", 1)
            if re.search(r"\bvararg\b", pname):
                raise ValueError(f"unsupported vararg Kotlin parameter {param!r} in {method_name}")
            pdesc, pjava = kt_type_to_jvm(ptype)
            param_descs.append(pdesc)
            param_javas.append(pjava)

        results[(fq_class, method_name)] = KotlinExternalMethod(
            visibility=raw_vis,
            param_descs=tuple(param_descs),
            ret_desc=ret_desc,
            ret_java=ret_java,
            param_javas=tuple(param_javas),
        )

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
            path_stack.append((indent, content[:-1].strip()))
            continue
        if [k for _, k in path_stack] == ["flutter", "plugin", "platforms", "android"]:
            m = re.match(r"^(package|pluginClass)\s*:\s*([^\s]+)\s*$", content)
            if m:
                key, val = m.group(1), m.group(2).strip("'\"")
                if key == "package":
                    pkg = val
                else:
                    plugin_cls = val
    if not pkg or not plugin_cls:
        raise ValueError(
            f"could not extract Android plugin package/pluginClass from pubspec.yaml "
            f"(pkg={pkg!r}, pluginClass={plugin_cls!r})"
        )
    return f"{pkg}.{plugin_cls}"


def _normalize_rust_type(param_decl: str) -> str:
    """Extract normalized Rust base type from `pattern: Type` (single-level generics and jni:: prefixes)."""
    if ":" not in param_decl:
        raise ValueError(f"malformed Rust parameter declaration: {param_decl!r}")
    _, raw_type = param_decl.split(":", 1)
    t = re.sub(r"<[^<>]*>", "", raw_type).strip()
    if "<" in t or ">" in t:
        raise ValueError(f"unsupported nested or unbalanced generics in Rust type {raw_type!r}")
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"\s*::\s*", "::", t)
    for prefix in ("jni::objects::", "jni::sys::", "jni::", "sys::"):
        if t.startswith(prefix):
            return t[len(prefix) :]
    return t


def _validate_rust_jni_return(symbol: str, rust_ret: str) -> tuple[str, str, str]:
    """Validate a Rust `extern "system" fn Java_*` return type -> (jni_desc, java_type, c_type)."""
    norm = _normalize_rust_type(f"ret: {rust_ret}")
    if norm in _RUST_RETURN_TYPES:
        return _RUST_RETURN_TYPES[norm]
    raise ValueError(
        f"unsupported Rust JNI export return type {rust_ret!r} (normalized {norm!r}) on {symbol}"
    )


def _validate_rust_jni_export_params(
    symbol: str,
    rust_params: list[str],
    kt_param_descs: tuple[str, ...],
) -> tuple[str, ...]:
    """Validate Rust JNI envelope and argument types against Kotlin's JVM descriptors."""
    if len(rust_params) < 2:
        raise ValueError(f"JNI export {symbol} has fewer than 2 envelope parameters: {rust_params}")

    env_base = _normalize_rust_type(rust_params[0])
    if env_base not in ("EnvUnowned", "JNIEnv", "Env"):
        raise ValueError(
            f"JNI export {symbol} parameter 0 must be EnvUnowned/JNIEnv/Env, got {rust_params[0]!r}"
        )

    cls_base = _normalize_rust_type(rust_params[1])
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
        rbase = _normalize_rust_type(rparam)
        entry = _RUST_ARG_TYPES.get(rbase)
        if entry is None:
            raise ValueError(
                f"JNI export {symbol} arg {idx} has unsupported Rust JNI type {rparam!r} "
                f"(normalized {rbase!r}) against Kotlin descriptor {kt_desc!r}"
            )
        c_type, accepts = entry
        if not accepts(kt_desc):
            raise ValueError(
                f"JNI export {symbol} arg {idx} has incompatible Rust type {rparam!r} "
                f"vs Kotlin descriptor {kt_desc!r}"
            )
        c_params.append(f"{c_type} arg{idx}")

    return tuple(c_params)


def _extract_jni_call_sig(
    inner_masked: str, inner_src: str, call_kind: str
) -> tuple[str, str, str, tuple[str, ...]]:
    """Parse `(method_name, jni_desc, java_ret, java_params)` from a call_*_method argument list."""
    name_matches = [
        inner_src[m.start(1) : m.end(1)]
        for m in re.finditer(rf"jni_str!\s*\(\s*{_RUST_STR_ARG_RE}\s*\)", inner_masked)
    ]
    if len(name_matches) != 1 or not name_matches[0]:
        raise ValueError(f"expected 1 non-empty jni_str! in {call_kind}, got {name_matches}: {inner_src!r}")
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


def parse_rust_jni_contract(
    rust_src: str, platform_init_kt_src: str, pubspec_text: str
) -> AndroidJniContract:
    """Parse the authoritative Android JNI contract from Rust, PlatformInit.kt, and pubspec.yaml."""
    masked = mask_comments_and_literals(rust_src, rust_raw_strings=True)
    kt_externals = parse_kotlin_external_methods(platform_init_kt_src)
    plugin_class = parse_pubspec_android_plugin(pubspec_text)

    # 1. Exported Rust -> JVM JNI symbols.
    export_re = re.compile(
        r"#\[\s*(?:unsafe\s*\(\s*)?no_mangle\s*\)?\s*\]"
        r"(?:\s*#\[[^\]]*\])*"
        r'\s*pub\s+extern\s+("[^"]*")\s+fn\s+(Java_[A-Za-z0-9_]+)\s*(?:<[^>]*>)?\s*\(',
        re.S,
    )
    native_exports: list[NativeExportContract] = []
    for m in export_re.finditer(masked):
        if rust_src[m.start(1) : m.end(1)] != '"system"':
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
        kt_ext = kt_externals[key]
        c_params = _validate_rust_jni_export_params(symbol, rust_params, kt_ext.param_descs)
        if kt_ext.ret_java != ret_java or kt_ext.ret_desc != ret_desc:
            raise ValueError(
                f"JNI export {symbol} returns {ret_java} ({ret_desc}) in Rust, "
                f"but PlatformInit.kt declares {kt_ext.ret_java} ({kt_ext.jni_descriptor})"
            )

        native_exports.append(
            NativeExportContract(
                symbol=symbol,
                class_name=fq_class,
                method_name=method_name,
                visibility=kt_ext.visibility,
                rust_param_count=len(kt_ext.param_descs),
                jni_descriptor=kt_ext.jni_descriptor,
                java_return=ret_java,
                java_params=kt_ext.param_javas,
                c_return=c_ret,
                c_params=c_params,
            )
        )

    if not native_exports:
        raise ValueError(
            'no #[unsafe(no_mangle)] pub extern "system" fn Java_* export found in android_init.rs'
        )

    exported_keys = {(e.class_name, e.method_name) for e in native_exports}
    extra_kt = set(kt_externals) - exported_keys
    if extra_kt:
        raise ValueError(
            f"PlatformInit.kt declares external fun(s) with no Rust JNI export: {sorted(extra_kt)}"
        )

    # 2. Bootstrap `call_method` invocations (`context.getClassLoader()` and `classLoader.loadClass(...)`).
    bootstrap_calls: list[BootstrapCallContract] = []
    for m in re.finditer(r"\.\s*call_method\s*\(", masked):
        inner_masked, close_idx = _extract_balanced_parens(masked, m.end() - 1)
        inner_src = rust_src[m.end() : close_idx]
        bm_name, bm_desc, _, _ = _extract_jni_call_sig(inner_masked, inner_src, "call_method")
        bootstrap_calls.append(BootstrapCallContract(method_name=bm_name, jni_descriptor=bm_desc))
    if len(bootstrap_calls) != 2:
        raise ValueError(
            f"expected exactly 2 bootstrap call_method sites (getClassLoader, loadClass) in "
            f"android_init.rs, got {bootstrap_calls!r}"
        )

    # 3. Target class resolved via `class_loader.loadClass(env.new_string("..."))`.
    load_classes: list[str] = []
    for m in re.finditer(rf"env\s*\.\s*new_string\s*\(\s*{_RUST_STR_ARG_RE}\s*\)", masked):
        cand = rust_src[m.start(1) : m.end(1)]
        if re.fullmatch(r"[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+\.[A-Z][A-Za-z0-9_]*", cand):
            load_classes.append(cand)
    if len(set(load_classes)) != 1:
        raise ValueError(
            f"expected exactly 1 Java class loaded via env.new_string in android_init.rs, got {load_classes}"
        )
    verifier_class = load_classes[0]

    # 4. Every `call_static_method(..., jni_str!(...), jni_sig!(...), ...)` call.
    static_methods: list[StaticMethodContract] = []
    seen_methods: dict[tuple[str, str], StaticMethodContract] = {}
    for m in re.finditer(r"\.\s*call_static_method\s*\(", masked):
        inner_masked, close_idx = _extract_balanced_parens(masked, m.end() - 1)
        inner_src = rust_src[m.end() : close_idx]
        method_name, jni_desc, ret_java, param_javas = _extract_jni_call_sig(
            inner_masked, inner_src, "call_static_method"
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
            raise ValueError(
                f"conflicting call_static_method signatures for {key}: {seen_methods[key]} vs {entry}"
            )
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
    """Parse unconditional `-keep class <fqcn> { <members...> }` rules (comment-stripped)."""
    clean = "\n".join(line.split("#", 1)[0] for line in rules_text.splitlines())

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
        members = kept.setdefault(m_cls.group(1), set())
        for stmt in m_cls.group(2).split(";"):
            norm = _normalize_proguard_member(stmt)
            if norm:
                members.add(norm)

    return kept


def validate_consumer_rules(contract: AndroidJniContract, rules_text: str) -> None:
    """Verify android/consumer-rules.pro explicitly keeps every JNI and plugin entry point."""
    kept = parse_proguard_keep_rules(rules_text)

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

    plugin_members = kept.get(contract.plugin_class)
    if not plugin_members:
        raise ValueError(f"consumer-rules.pro missing -keep class {contract.plugin_class}")
    if "*" not in plugin_members and "public <init>()" not in plugin_members and "<init>()" not in plugin_members:
        raise ValueError(
            f"consumer-rules.pro for {contract.plugin_class} does not keep constructor/members: "
            f"{sorted(plugin_members)}"
        )


def parse_dex_method_lines(dex_code_text: str) -> dict[str, set[str]]:
    """Parse `.method <modifiers...> <name><descriptor>` lines from `apkanalyzer dex code`."""
    methods: dict[str, set[str]] = {}
    for line in dex_code_text.splitlines():
        s = line.strip()
        if not s.startswith(".method "):
            continue
        tokens = s.split()
        if len(tokens) >= 2:
            methods[tokens[-1]] = set(tokens[1:-1])
    return methods


def validate_dex_contract(
    contract: AndroidJniContract,
    defined_classes: set[str],
    class_dex_code: dict[str, str],
) -> None:
    """Validate that an R8-minified release APK preserved the exact JNI contract."""
    if "com.nllewellyn.nts.RevocationCheck" in defined_classes:
        raise ValueError(
            "APK appears unminified: internal class com.nllewellyn.nts.RevocationCheck is still "
            "defined un-obfuscated (expected R8 release build with isMinifyEnabled=true)"
        )

    aar_classes = sorted(c for c in defined_classes if c.startswith("org.rustls.platformverifier."))
    if aar_classes:
        raise ValueError(f"unexpected rustls-platform-verifier AAR class(es) present in APK: {aar_classes}")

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
            f"missing kept public instance onAttachedToEngine on {contract.plugin_class}; "
            f"found {sorted(plugin_methods)}"
        )


def validate_elf_jni_exports(contract: AndroidJniContract, nm_defined_dyn_output: str) -> None:
    """Verify that libnts_rust.so exports every Rust `Java_*` JNI symbol as a defined text symbol."""
    exported_text_syms: set[str] = set()
    for line in nm_defined_dyn_output.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[1] in ("T", "W"):
            exported_text_syms.add(parts[2].split("@", 1)[0])
    for exp in contract.native_exports:
        if exp.symbol not in exported_text_syms:
            raise ValueError(
                f"libnts_rust.so missing exported dynamic JNI symbol {exp.symbol} "
                f"(found Java_* symbols: {sorted(s for s in exported_text_syms if s.startswith('Java_'))})"
            )


def validate_source_manifest_str(xml_text: str) -> None:
    """Validate that plugin AndroidManifest.xml declares no permissions and wires networkSecurityConfig."""
    root = ET.fromstring(xml_text)
    if root.tag != "manifest":
        raise ValueError(f"expected <manifest> root, got <{root.tag}>")
    perms = list(root.iter("uses-permission"))
    if perms:
        raise ValueError(f"plugin manifest must not declare uses-permission: {[p.attrib for p in perms]}")
    apps = root.findall("application")
    if len(apps) != 1:
        raise ValueError(f"expected 1 <application> element, got {len(apps)}")
    cfg = apps[0].attrib.get(f"{ANDROID_NS}networkSecurityConfig")
    if cfg != "@xml/network_security_config":
        raise ValueError(f"unexpected android:networkSecurityConfig={cfg!r}")


def validate_source_manifest(path: str) -> None:
    """Validate plugin AndroidManifest.xml from disk."""
    with open(path, encoding="utf-8") as f:
        validate_source_manifest_str(f.read())


def resolve_manifest_nsc_files(manifest_str: str, resources_str: str) -> list[str]:
    """Resolve all compiled XML resource files for the manifest's `android:networkSecurityConfig`."""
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
        raise ValueError(
            f"expected source XML children [base-config, domain-config], got {[c.tag for c in children]}"
        )
    base_cfg, dom_cfg = children
    if base_cfg.attrib != {"cleartextTrafficPermitted": "false"} or list(base_cfg):
        raise ValueError(
            f"unexpected source XML <base-config>: attrs={base_cfg.attrib!r}, children={len(list(base_cfg))}"
        )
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


def validate_source_nsc_policy_str(xml_text: str) -> list[tuple[str, bool]]:
    """Validate source `network_security_config.xml` structure plus pinned count, spot domains, and SHA-256."""
    entries = parse_source_nsc_domains_str(xml_text)
    for host, inc in entries:
        if not inc:
            raise ValueError(f"expected includeSubdomains=true on {host!r}")
    if entries != sorted(entries):
        raise ValueError("domain entries must be strictly sorted and unique")
    if len(entries) != EXPECTED_DOMAIN_COUNT:
        raise ValueError(f"expected {EXPECTED_DOMAIN_COUNT} domains, got {len(entries)}")
    hosts = {h for h, _ in entries}
    for req in REQUIRED_SPOT_DOMAINS:
        if req not in hosts:
            raise ValueError(f"missing required CRL host {req}")
    digest = hashlib.sha256(
        ("\n".join(f"{h}:true" for h, _ in entries) + "\n").encode("utf-8")
    ).hexdigest()
    if digest != EXPECTED_DOMAIN_SHA256:
        raise ValueError(f"domain fixture sha256 mismatch: got {digest}")
    return entries


def validate_source_nsc_policy(path: str) -> list[tuple[str, bool]]:
    """Validate source `network_security_config.xml` policy pins from disk."""
    with open(path, encoding="utf-8") as f:
        return validate_source_nsc_policy_str(f.read())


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


def _read_utf8(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def load_contract_from_repo(repo_root: str) -> tuple[AndroidJniContract, str, str, str, str]:
    rust_src = _read_utf8(os.path.join(repo_root, "rust", "src", "android_init.rs"))
    platform_init_kt = _read_utf8(
        os.path.join(repo_root, "android", "src", "main", "kotlin", "com", "nllewellyn", "nts", "PlatformInit.kt")
    )
    pubspec_text = _read_utf8(os.path.join(repo_root, "pubspec.yaml"))
    rules_text = _read_utf8(os.path.join(repo_root, "android", "consumer-rules.pro"))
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


def cmd_check_rules(args: argparse.Namespace) -> int:
    contract, _, _, _, rules_text = load_contract_from_repo(args.repo_root)
    validate_bootstrap_calls(contract)
    validate_consumer_rules(contract, rules_text)
    print(
        f"Android JNI rules contract verified: {len(contract.native_exports)} native export(s), "
        f"{len(contract.bootstrap_calls)} bootstrap lookup(s), "
        f"{len(contract.static_methods)} static method(s) on {contract.verifier_class}, "
        f"plugin {contract.plugin_class}"
    )
    return 0


def cmd_check_xml(args: argparse.Namespace) -> int:
    manifest_path = os.path.join(args.repo_root, "android", "src", "main", "AndroidManifest.xml")
    nsc_path = os.path.join(
        args.repo_root, "android", "src", "main", "res", "xml", "network_security_config.xml"
    )
    validate_source_manifest(manifest_path)
    entries = validate_source_nsc_policy(nsc_path)
    print(
        f"Android XML policy verified: AndroidManifest.xml + network_security_config.xml "
        f"({len(entries)} domains, sha256 match)"
    )
    return 0


def cmd_check_apk(args: argparse.Namespace) -> int:
    contract, _, _, _, rules_text = load_contract_from_repo(args.repo_root)
    validate_bootstrap_calls(contract)
    validate_consumer_rules(contract, rules_text)

    apk_path = args.apk
    apkanalyzer = args.apkanalyzer
    aapt2 = args.aapt2
    nm_tool = _resolve_nm_tool(args.nm)
    src_nsc = os.path.join(
        args.repo_root, "android", "src", "main", "res", "xml", "network_security_config.xml"
    )

    # 1. Inspect defined DEX classes in the release APK.
    dex_packages = subprocess.check_output(
        [apkanalyzer, "dex", "packages", "--defined-only", apk_path], text=True
    )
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

    # 3. Verify native library inside the APK exports every Rust JNI symbol.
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
    expected_domains = validate_source_nsc_policy(src_nsc)
    for rf in resolved_files:
        rf_tree = subprocess.check_output([aapt2, "dump", "xmltree", apk_path, "--file", rf], text=True)
        validate_apk_xmltree(rf_tree, expected_domains)

    print(
        f"Release APK JNI, R8 & policy verified: {args.native_lib} exports {contract.native_exports[0].symbol}, "
        f"{len(contract.static_methods)} verifier methods + nativeInit + {contract.plugin_class} kept after R8, "
        f"manifest -> {', '.join(resolved_files)} ({len(expected_domains)} CRL domains 1:1)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify Android JNI contract, R8 keep rules, XML policy, and release APK."
    )
    parser.add_argument(
        "--repo-root",
        default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        help="Repository root directory (defaults to parent of tool/)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("emit-jni-spec", help="Emit extracted Rust JNI contract as JSON")
    sub.add_parser("check-rules", help="Validate Rust/Kotlin JNI contract against android/consumer-rules.pro")
    sub.add_parser("check-xml", help="Validate AndroidManifest.xml and pinned network_security_config.xml")

    apk_p = sub.add_parser(
        "check-apk", help="Validate R8-minified release APK DEX, native JNI exports, and NSC policy"
    )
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
    if args.cmd == "check-xml":
        return cmd_check_xml(args)
    if args.cmd == "check-apk":
        return cmd_check_apk(args)
    raise AssertionError(f"unhandled subcommand: {args.cmd}")


if __name__ == "__main__":
    sys.exit(main())
