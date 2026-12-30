#!/usr/bin/env python3
"""Unit and negative self-tests for tool/check_android_jni_contract.py."""

from __future__ import annotations

import os
import re
import sys
import unittest
import xml.etree.ElementTree as ET

TOOL_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TOOL_DIR)
if TOOL_DIR not in sys.path:
    sys.path.insert(0, TOOL_DIR)

import check_android_jni_contract as checker  # noqa: E402


def _sub_once(text: str, pattern: str, replacement: str, label: str) -> str:
    mutated, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise AssertionError(f"test setup failed ({label}): pattern {pattern!r} matched {count} times")
    return mutated


def _mutate_dex_method_header(dex_text: str, target_sig: str, transform, label: str) -> str:
    lines = dex_text.splitlines()
    hits = 0
    for idx, line in enumerate(lines):
        tokens = line.strip().split()
        if len(tokens) >= 2 and tokens[0] == ".method" and tokens[-1] == target_sig:
            new_line = transform(tokens)
            if new_line == line:
                raise AssertionError(f"test setup failed ({label}): header transform was a no-op")
            lines[idx] = new_line
            hits += 1
    if hits != 1:
        raise AssertionError(f"test setup failed ({label}): matched {hits} headers for {target_sig!r}")
    return "\n".join(lines) + "\n"


def _inject_xmltree_child(tree_text: str, parent_tag: str, child_tag: str) -> str:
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
        raise AssertionError(f"test setup failed: missing E: {parent_tag}")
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
        raise AssertionError(f"test setup failed: injecting {child_tag} under {parent_tag} was a no-op")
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

_MOCK_DEFINED_CLASSES = {
    "com.nllewellyn.nts.PlatformInit",
    "com.nllewellyn.nts.AndroidCertVerifier",
    "com.nllewellyn.nts.NtsPlugin",
}

_MOCK_DEX_CODE = {
    "com.nllewellyn.nts.PlatformInit": (
        ".method private static native nativeInit(Landroid/content/Context;)Z\n"
    ),
    "com.nllewellyn.nts.AndroidCertVerifier": (
        ".method public static isAvailable()Z\n"
        ".method public static verifyCertificateChain(Ljava/lang/String;[BJJ[[B)Ljava/lang/String;\n"
    ),
    "com.nllewellyn.nts.NtsPlugin": (
        ".method public constructor <init>()V\n"
        ".method public onAttachedToEngine(Lio/flutter/embedding/engine/plugins/FlutterPlugin$FlutterPluginBinding;)V\n"
    ),
}

_MOCK_NM_OUTPUT = (
    "0000000000189d2c T Java_com_nllewellyn_nts_PlatformInit_nativeInit\n"
    "000000000018a000 T Java_other_Helper_ping@NTS_1\n"
)

_MOCK_MANIFEST = (
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
    '<application android:networkSecurityConfig="@ref/0x7f100001"/>'
    "</manifest>"
)

_MOCK_RESOURCES = (
    "  type xml id=10 entryCount=1\n"
    "    resource 0x7f100001 xml/network_security_config\n"
    "      () (file) res/xml/network_security_config.xml type=XML\n"
)

_MOCK_XMLTREE = (
    "E: network-security-config (line=2)\n"
    "    E: base-config (line=3)\n"
    "      A: cleartextTrafficPermitted=false\n"
    "    E: domain-config (line=4)\n"
    "      A: cleartextTrafficPermitted=true\n"
    "        E: domain (line=5)\n"
    "          A: includeSubdomains=true\n"
    "            T: 'crl.example.test'\n"
)


class TestRulesAndParser(unittest.TestCase):
    def setUp(self) -> None:
        self.base_contract = checker.parse_rust_jni_contract(
            _FIXTURE_RUST, _FIXTURE_KT, _FIXTURE_PUBSPEC
        )
        checker.validate_bootstrap_calls(self.base_contract)
        checker.validate_consumer_rules(self.base_contract, _FIXTURE_RULES)

    def test_real_repo_contract_and_rules(self) -> None:
        contract, _, _, _, rules_text = checker.load_contract_from_repo(REPO_ROOT)
        checker.validate_bootstrap_calls(contract)
        checker.validate_consumer_rules(contract, rules_text)

    def test_harmless_edits_preserve_contract(self) -> None:
        harmless_rust = (
            "// jlong, jlong\n"
            "/* outer /* nested */ comment */\n"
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
        harmless_rules = (
            "# public static java.lang.String verifyCertificateChain(java.lang.String, byte[], long, long, byte[][]);\n"
            + _FIXTURE_RULES
        )
        contract = checker.parse_rust_jni_contract(harmless_rust, harmless_kt, _FIXTURE_PUBSPEC)
        self.assertEqual(contract, self.base_contract)
        checker.validate_bootstrap_calls(contract)
        checker.validate_consumer_rules(contract, harmless_rules)

    def test_rejects_renamed_static_method_in_rust(self) -> None:
        rust_renamed = _sub_once(
            _FIXTURE_RUST,
            r'jni_str!\("verifyCertificateChain"\)',
            'jni_str!("verifyCertRenamed")',
            "rust rename",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(
                checker.parse_rust_jni_contract(rust_renamed, _FIXTURE_KT, _FIXTURE_PUBSPEC),
                _FIXTURE_RULES,
            )

    def test_rejects_changed_param_type_in_rust(self) -> None:
        rust_sig = _sub_once(_FIXTURE_RUST, r"jlong,\s*jlong", "jint, jlong", "rust param type")
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(
                checker.parse_rust_jni_contract(rust_sig, _FIXTURE_KT, _FIXTURE_PUBSPEC),
                _FIXTURE_RULES,
            )

    def test_rejects_renamed_rust_export(self) -> None:
        rust_export = _sub_once(
            _FIXTURE_RUST,
            r'(pub\s+extern\s+"system"\s+fn\s+)Java_com_nllewellyn_nts_PlatformInit_nativeInit',
            r"\1Java_com_nllewellyn_nts_PlatformInit_nativeInitRenamed",
            "rust export rename",
        )
        with self.assertRaises(ValueError):
            checker.parse_rust_jni_contract(rust_export, _FIXTURE_KT, _FIXTURE_PUBSPEC)

    def test_rejects_incompatible_rust_native_arg_type(self) -> None:
        rust_bad_arg = _sub_once(
            _FIXTURE_RUST, r"(context\s*:\s*)JObject<[^>]+>", r"\1jboolean", "rust native arg type"
        )
        with self.assertRaises(ValueError):
            checker.parse_rust_jni_contract(rust_bad_arg, _FIXTURE_KT, _FIXTURE_PUBSPEC)

    def test_rejects_incompatible_rust_envelope_class_type(self) -> None:
        rust_bad_env = _sub_once(
            _FIXTURE_RUST, r"(_class\s*:\s*)JClass<[^>]+>", r"\1f64", "rust envelope class type"
        )
        with self.assertRaises(ValueError):
            checker.parse_rust_jni_contract(rust_bad_env, _FIXTURE_KT, _FIXTURE_PUBSPEC)

    def test_rejects_drifted_load_class_return(self) -> None:
        rust_bad_load_cls = _sub_once(
            _FIXTURE_RUST,
            r"(jni_sig!\s*\(\s*\(\s*java\.lang\.String\s*\)\s*->\s*)java\.lang\.Class\b",
            r"\1java.lang.ClassLoader",
            "rust loadClass return descriptor",
        )
        with self.assertRaises(ValueError):
            checker.validate_bootstrap_calls(
                checker.parse_rust_jni_contract(rust_bad_load_cls, _FIXTURE_KT, _FIXTURE_PUBSPEC)
            )

    def test_rejects_drifted_get_class_loader_name(self) -> None:
        rust_bad_get_cl = _sub_once(
            _FIXTURE_RUST,
            r'jni_str!\s*\(\s*"getClassLoader"\s*\)',
            'jni_str!("getClassLoaderBroken")',
            "rust getClassLoader name",
        )
        with self.assertRaises(ValueError):
            checker.validate_bootstrap_calls(
                checker.parse_rust_jni_contract(rust_bad_get_cl, _FIXTURE_KT, _FIXTURE_PUBSPEC)
            )

    def test_rejects_changed_kotlin_param_type(self) -> None:
        kt_bad_param = _sub_once(
            _FIXTURE_KT,
            r"(external\s+fun\s+nativeInit\(\s*context:\s*)Context\)",
            r"\1String)",
            "kt param",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(
                checker.parse_rust_jni_contract(_FIXTURE_RUST, kt_bad_param, _FIXTURE_PUBSPEC),
                _FIXTURE_RULES,
            )

    def test_rejects_dropped_verify_rule(self) -> None:
        rules_drop_verify = _sub_once(
            _FIXTURE_RULES,
            r"^[ \t]*public static java\.lang\.String verifyCertificateChain[^\n]*\n?",
            "",
            "drop verify keep",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(self.base_contract, rules_drop_verify)

    def test_rejects_changed_rule_signature(self) -> None:
        rules_bad_sig = _sub_once(
            _FIXTURE_RULES,
            r"(verifyCertificateChain\([^\n]*?)byte\[\]\[\]",
            r"\1byte[]",
            "rules param type",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(self.base_contract, rules_bad_sig)

    def test_rejects_commented_keep_rule(self) -> None:
        rules_commented = _sub_once(
            _FIXTURE_RULES,
            r"^([ \t]*)(public static java\.lang\.String verifyCertificateChain)",
            r"\1# \2",
            "commented keep rule",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(self.base_contract, rules_commented)

    def test_rejects_removed_platform_init_block(self) -> None:
        rules_no_pi = _sub_once(
            _FIXTURE_RULES,
            r"-keep\s+class\s+com\.nllewellyn\.nts\.PlatformInit\s*\{[^}]*\}",
            "",
            "drop PlatformInit",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(self.base_contract, rules_no_pi)

    def test_rejects_nullable_kotlin_primitive_return(self) -> None:
        kt_nullable_ret = _sub_once(
            _FIXTURE_KT,
            r"(external\s+fun\s+nativeInit\([^)]*\)\s*:\s*)Boolean\b",
            r"\1Boolean?",
            "kt nullable Boolean return",
        )
        with self.assertRaises(ValueError):
            checker.parse_rust_jni_contract(_FIXTURE_RUST, kt_nullable_ret, _FIXTURE_PUBSPEC)

    def test_byte_array_vs_boxed_array(self) -> None:
        rust_byte_arr = _sub_once(
            _FIXTURE_RUST, r"context:\s*JObject<'local>", "data: JByteArray<'local>", "rust JByteArray"
        )
        kt_boxed_arr = _sub_once(
            _FIXTURE_KT, r"context:\s*Context", "data: Array<Byte>", "kt Array<Byte>"
        )
        with self.assertRaises(ValueError):
            checker.parse_rust_jni_contract(rust_byte_arr, kt_boxed_arr, _FIXTURE_PUBSPEC)

        kt_prim_arr = _sub_once(_FIXTURE_KT, r"context:\s*Context", "data: ByteArray", "kt ByteArray")
        contract = checker.parse_rust_jni_contract(rust_byte_arr, kt_prim_arr, _FIXTURE_PUBSPEC)
        self.assertEqual(contract.native_exports[0].jni_descriptor, "([B)Z")

        kt_nullable_arr = _sub_once(
            _FIXTURE_KT, r"context:\s*Context", "data: ByteArray?", "kt ByteArray?"
        )
        nullable_contract = checker.parse_rust_jni_contract(
            rust_byte_arr, kt_nullable_arr, _FIXTURE_PUBSPEC
        )
        self.assertEqual(nullable_contract.native_exports[0].jni_descriptor, "([B)Z")

    def test_rejects_conditional_if_keep(self) -> None:
        rules_if_cond = _sub_once(
            _FIXTURE_RULES,
            r"(-keep\s+class\s+com\.nllewellyn\.nts\.AndroidCertVerifier)",
            r"-if class com.nts.example.MainActivity\n\1",
            "conditional -if keep",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(self.base_contract, rules_if_cond)

    def test_rejects_conditional_if_block_keep(self) -> None:
        rules_if_block = _sub_once(
            _FIXTURE_RULES,
            r"(-keep\s+class\s+com\.nllewellyn\.nts\.AndroidCertVerifier)",
            r"-if class com.nts.example.MainActivity {\n    void onCreate(android.os.Bundle);\n}\n\1",
            "conditional -if block keep",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(self.base_contract, rules_if_block)

    def test_rejects_allowshrinking_keep(self) -> None:
        rules_allowshrink = _sub_once(
            _FIXTURE_RULES,
            r"-keep(\s+class\s+com\.nllewellyn\.nts\.AndroidCertVerifier)",
            r"-keep,allowshrinking\1",
            "allowshrinking keep",
        )
        with self.assertRaises(ValueError):
            checker.validate_consumer_rules(self.base_contract, rules_allowshrink)

    def test_fail_closed_unsupported_types_and_symbols(self) -> None:
        for kt_sample in (
            "package p\nobject O { external fun f(x: UnknownType): Boolean }\n",
            "package p\nobject O { external fun f(): Unit }\n",
            "package p\nobject O { external fun f(u: Unit): Boolean }\n",
            "package p\nobject O { external fun f(vararg x: Int): Boolean }\n",
        ):
            with self.subTest(kt_sample=kt_sample):
                with self.assertRaises(ValueError):
                    checker.parse_kotlin_external_methods(kt_sample)

        for bad_sym in ("Java_a_1b_c", "Java_a_b_c__I"):
            with self.subTest(bad_sym=bad_sym):
                with self.assertRaises(ValueError):
                    checker.demangle_jni_symbol(bad_sym)

        with self.assertRaises(AssertionError):
            _sub_once("a a", "a", "b", "ambiguous")

        rust_bad_ret = _sub_once(_FIXTURE_RUST, r"\) -> jboolean\s*\{", ") -> f64 {", "rust f64 return")
        with self.assertRaisesRegex(ValueError, "unsupported Rust JNI export return type"):
            checker.parse_rust_jni_contract(rust_bad_ret, _FIXTURE_KT, _FIXTURE_PUBSPEC)

        rust_bad_arg = _sub_once(
            _FIXTURE_RUST, r"context: JObject<'local>", "context: JString<'local>", "rust JString arg"
        )
        with self.assertRaisesRegex(ValueError, "unsupported Rust JNI type"):
            checker.parse_rust_jni_contract(rust_bad_arg, _FIXTURE_KT, _FIXTURE_PUBSPEC)

    def test_qualified_and_aliased_kotlin_builtins(self) -> None:
        kt_sample = (
            "package p\n"
            "import kotlin.Int as KInt\n"
            "object O {\n"
            "    external fun f(\n"
            "        a: kotlin.Boolean,\n"
            "        b: kotlin.Int,\n"
            "        c: kotlin.ByteArray,\n"
            "        d: kotlin.ByteArray?,\n"
            "        e: kotlin.String,\n"
            "        f: KInt,\n"
            "    ): kotlin.Boolean\n"
            "}\n"
        )
        method = checker.parse_kotlin_external_methods(kt_sample)[("p.O", "f")]
        self.assertEqual(method.jni_descriptor, "(ZI[B[BLjava/lang/String;I)Z")

        # Qualified kotlin.Int must not pass as an object descriptor against Rust JObject.
        kt_qual_int = _sub_once(
            _FIXTURE_KT, r"context:\s*Context", "context: kotlin.Int", "kt kotlin.Int"
        )
        with self.assertRaises(ValueError):
            checker.parse_rust_jni_contract(_FIXTURE_RUST, kt_qual_int, _FIXTURE_PUBSPEC)

        for bad_kt in (
            "package p\nobject O { external fun f(x: kotlin.Int?): Boolean }\n",
            "package p\nobject O { external fun f(x: kotlin.Boolean?): Boolean }\n",
            "package p\nobject O { external fun f(): kotlin.Unit }\n",
            "package p\nobject O { external fun f(x: kotlin.Byte): Boolean }\n",
            "package p\nobject O { external fun f(x: kotlin.Any): Boolean }\n",
            "package p\nimport kotlin.Int as KInt\nobject O { external fun f(x: KInt?): Boolean }\n",
            "package p\nimport kotlin.Any as KAny\nobject O { external fun f(x: KAny): Boolean }\n",
        ):
            with self.subTest(bad_kt=bad_kt):
                with self.assertRaises(ValueError):
                    checker.parse_kotlin_external_methods(bad_kt)

    def test_fail_closed_unclosed_comment_and_string(self) -> None:
        with self.assertRaises(ValueError):
            checker.mask_comments_and_literals("/* unclosed", rust_raw_strings=True)
        with self.assertRaises(ValueError):
            checker.mask_comments_and_literals('"unclosed', rust_raw_strings=False)


class TestApkContract(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = checker.parse_rust_jni_contract(
            _FIXTURE_RUST, _FIXTURE_KT, _FIXTURE_PUBSPEC
        )
        checker.validate_dex_contract(self.contract, _MOCK_DEFINED_CLASSES, _MOCK_DEX_CODE)
        checker.validate_elf_jni_exports(self.contract, _MOCK_NM_OUTPUT)

    def test_versioned_elf_symbol_accepted(self) -> None:
        versioned_nm = "0000000000189d2c T Java_com_nllewellyn_nts_PlatformInit_nativeInit@NTS_1\n"
        checker.validate_elf_jni_exports(self.contract, versioned_nm)

    def test_rejects_unminified_apk(self) -> None:
        with self.assertRaises(ValueError):
            checker.validate_dex_contract(
                self.contract,
                _MOCK_DEFINED_CLASSES | {"com.nllewellyn.nts.RevocationCheck"},
                _MOCK_DEX_CODE,
            )

    def test_rejects_stray_aar_class(self) -> None:
        with self.assertRaises(ValueError):
            checker.validate_dex_contract(
                self.contract,
                _MOCK_DEFINED_CLASSES | {"org.rustls.platformverifier.SomeAarHelper"},
                _MOCK_DEX_CODE,
            )

    def test_rejects_renamed_verifier_method_in_dex(self) -> None:
        target_sm = self.contract.static_methods[-1]
        target_sig = f"{target_sm.method_name}{target_sm.jni_descriptor}"
        mut_dex = dict(_MOCK_DEX_CODE)
        mut_dex[self.contract.verifier_class] = _mutate_dex_method_header(
            _MOCK_DEX_CODE[self.contract.verifier_class],
            target_sig,
            lambda toks: " ".join([*toks[:-1], f"a{target_sm.jni_descriptor}"]),
            "dex rename verifier static method",
        )
        with self.assertRaises(ValueError):
            checker.validate_dex_contract(self.contract, _MOCK_DEFINED_CLASSES, mut_dex)

    def test_rejects_changed_verifier_descriptor_in_dex(self) -> None:
        target_sm = self.contract.static_methods[-1]
        target_sig = f"{target_sm.method_name}{target_sm.jni_descriptor}"
        mut_dex = dict(_MOCK_DEX_CODE)
        mut_dex[self.contract.verifier_class] = _mutate_dex_method_header(
            _MOCK_DEX_CODE[self.contract.verifier_class],
            target_sig,
            lambda toks: " ".join([*toks[:-1], f"{target_sm.method_name}(I)V"]),
            "dex changed verifier descriptor",
        )
        with self.assertRaises(ValueError):
            checker.validate_dex_contract(self.contract, _MOCK_DEFINED_CLASSES, mut_dex)

    def test_rejects_non_static_verifier_method_in_dex(self) -> None:
        first_sm = self.contract.static_methods[0]
        first_sig = f"{first_sm.method_name}{first_sm.jni_descriptor}"
        mut_dex = dict(_MOCK_DEX_CODE)
        mut_dex[self.contract.verifier_class] = _mutate_dex_method_header(
            _MOCK_DEX_CODE[self.contract.verifier_class],
            first_sig,
            lambda toks: " ".join([t for t in toks[:-1] if t != "static"] + [toks[-1]]),
            "dex non-static verifier method",
        )
        with self.assertRaises(ValueError):
            checker.validate_dex_contract(self.contract, _MOCK_DEFINED_CLASSES, mut_dex)

    def test_rejects_non_native_export_in_dex(self) -> None:
        first_exp = self.contract.native_exports[0]
        first_sig = f"{first_exp.method_name}{first_exp.jni_descriptor}"
        mut_dex = dict(_MOCK_DEX_CODE)
        mut_dex[first_exp.class_name] = _mutate_dex_method_header(
            _MOCK_DEX_CODE[first_exp.class_name],
            first_sig,
            lambda toks: " ".join([t for t in toks[:-1] if t != "native"] + [toks[-1]]),
            "dex non-native export method",
        )
        with self.assertRaises(ValueError):
            checker.validate_dex_contract(self.contract, _MOCK_DEFINED_CLASSES, mut_dex)

    def test_rejects_missing_elf_symbol(self) -> None:
        first_exp = self.contract.native_exports[0]
        nm_kept = [
            line
            for line in _MOCK_NM_OUTPUT.splitlines()
            if not (
                len(line.strip().split()) >= 3
                and line.strip().split()[2].split("@", 1)[0] == first_exp.symbol
            )
        ]
        with self.assertRaises(ValueError):
            checker.validate_elf_jni_exports(self.contract, "\n".join(nm_kept) + "\n")


class TestApkManifestAndXmltree(unittest.TestCase):
    def test_manifest_resolution_variants(self) -> None:
        self.assertEqual(
            checker.resolve_manifest_nsc_files(_MOCK_MANIFEST, _MOCK_RESOURCES),
            ["res/xml/network_security_config.xml"],
        )

        alt_manifest = _sub_once(
            _MOCK_MANIFEST,
            r'android:networkSecurityConfig="[^"]+"',
            'android:networkSecurityConfig="@ref/0x7f10dead"',
            "alt manifest config",
        )
        alt_resources = (
            _MOCK_RESOURCES
            + "    resource 0x7f10dead xml/other_config\n"
            + "      () (file) res/xml/other_config.xml type=XML\n"
        )
        with self.assertRaises(ValueError):
            checker.resolve_manifest_nsc_files(alt_manifest, alt_resources)

        nsc_header_re = (
            r"^([ \t]*)(resource[ \t]+0x[0-9a-fA-F]+[ \t]+xml/network_security_config(?:[ \t]+.*)?)$"
        )
        alias_res = _sub_once(
            _MOCK_RESOURCES,
            nsc_header_re,
            r"\1\2\n\1  (v28) @xml/other_config",
            "qualified alias nsc resource",
        )
        with self.assertRaises(ValueError):
            checker.resolve_manifest_nsc_files(_MOCK_MANIFEST, alias_res)

        multi_res = _sub_once(
            _MOCK_RESOURCES,
            nsc_header_re,
            r"\1\2\n\1  (v24) (file) res/xml/nsc_v24_override.xml type=XML",
            "multi-qualifier nsc resource",
        )
        self.assertEqual(
            checker.resolve_manifest_nsc_files(_MOCK_MANIFEST, multi_res),
            ["res/xml/nsc_v24_override.xml", "res/xml/network_security_config.xml"],
        )

    def test_xmltree_unpinned_elements_rejected(self) -> None:
        expected = [("crl.example.test", True)]
        checker.validate_apk_xmltree(_MOCK_XMLTREE, expected)
        for parent, child in (
            ("base-config", "trust-anchors"),
            ("domain-config", "trust-anchors"),
            ("network-security-config", "debug-overrides"),
        ):
            with self.subTest(parent=parent, child=child):
                with self.assertRaises(ValueError):
                    checker.validate_apk_xmltree(
                        _inject_xmltree_child(_MOCK_XMLTREE, parent, child), expected
                    )

    def test_xmltree_booleans_and_domain_validation(self) -> None:
        bad_bool_tree = _MOCK_XMLTREE.replace("includeSubdomains=true", "includeSubdomains=notabool", 1)
        with self.assertRaises(ValueError):
            checker.validate_apk_xmltree(bad_bool_tree, [("crl.example.test", False)])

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
        checker.validate_apk_xmltree(typed_false_tree, [("crl.example.test", False)])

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
        with self.assertRaises(ValueError):
            checker.validate_apk_xmltree(empty_domain_tree, [("crl.example.test", True)])

        trailing_text_tree = typed_false_tree.replace(
            "T: 'crl.example.test'", "T: 'crl.example.test' extra", 1
        )
        with self.assertRaises(ValueError):
            checker.validate_apk_xmltree(trailing_text_tree, [("crl.example.test", False)])

        wildcard_domain_tree = typed_false_tree.replace(
            "T: 'crl.example.test'", "T: '*.example.test'", 1
        )
        with self.assertRaises(ValueError):
            checker.validate_apk_xmltree(wildcard_domain_tree, [("*.example.test", False)])

        sibling_text_tree = typed_false_tree + "        T: 'stray.example.test'\n"
        with self.assertRaises(ValueError):
            checker.validate_apk_xmltree(sibling_text_tree, [("crl.example.test", False)])

        bad_source_xml = (
            "<network-security-config>"
            '<base-config cleartextTrafficPermitted="false"/>'
            '<domain-config cleartextTrafficPermitted="true">'
            '<domain includeSubdomains="true">  </domain>'
            "</domain-config>"
            "</network-security-config>"
        )
        with self.assertRaises(ValueError):
            checker.parse_source_nsc_domains_str(bad_source_xml)


class TestBundledXmlPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest_path = os.path.join(REPO_ROOT, "android", "src", "main", "AndroidManifest.xml")
        self.nsc_path = os.path.join(
            REPO_ROOT, "android", "src", "main", "res", "xml", "network_security_config.xml"
        )
        ET.register_namespace("android", "http://schemas.android.com/apk/res/android")
        ET.register_namespace("tools", "http://schemas.android.com/tools")

    def _mutate(self, src_path: str, mutate_fn) -> str:
        tree = ET.parse(src_path)
        mutate_fn(tree.getroot())
        return ET.tostring(tree.getroot(), encoding="unicode")

    def _require_child(self, parent: ET.Element, tag: str) -> ET.Element:
        child = parent.find(tag)
        if child is None:
            raise AssertionError(f"test setup failed: missing <{tag}>")
        return child

    def _add_user_trust_anchors(self, parent: ET.Element) -> None:
        ta = ET.SubElement(parent, "trust-anchors")
        ET.SubElement(ta, "certificates", {"src": "user"})

    def test_real_repo_manifest_and_nsc(self) -> None:
        checker.validate_source_manifest(self.manifest_path)
        entries = checker.validate_source_nsc_policy(self.nsc_path)
        self.assertEqual(len(entries), checker.EXPECTED_DOMAIN_COUNT)

    def test_rejects_manifest_comment_only_wiring(self) -> None:
        def mutate(root: ET.Element) -> None:
            root.remove(self._require_child(root, "application"))
            root.append(ET.Comment(' android:networkSecurityConfig="@xml/network_security_config" '))

        mutated = self._mutate(self.manifest_path, mutate)
        self.assertIn("@xml/network_security_config", mutated)
        with self.assertRaises(ValueError):
            checker.validate_source_manifest_str(mutated)

    def test_rejects_manifest_internet_permission(self) -> None:
        mutated = self._mutate(
            self.manifest_path,
            lambda root: root.insert(
                0,
                ET.Element(
                    "uses-permission", {f"{checker.ANDROID_NS}name": "android.permission.INTERNET"}
                ),
            ),
        )
        with self.assertRaises(ValueError):
            checker.validate_source_manifest_str(mutated)

    def test_rejects_nsc_base_cleartext_true(self) -> None:
        mutated = self._mutate(
            self.nsc_path,
            lambda root: self._require_child(root, "base-config").set(
                "cleartextTrafficPermitted", "true"
            ),
        )
        with self.assertRaises(ValueError):
            checker.validate_source_nsc_policy_str(mutated)

    def test_rejects_nsc_base_trust_anchors(self) -> None:
        mutated = self._mutate(
            self.nsc_path,
            lambda root: self._add_user_trust_anchors(self._require_child(root, "base-config")),
        )
        with self.assertRaises(ValueError):
            checker.validate_source_nsc_policy_str(mutated)

    def test_rejects_nsc_domain_trust_anchors(self) -> None:
        mutated = self._mutate(
            self.nsc_path,
            lambda root: self._add_user_trust_anchors(self._require_child(root, "domain-config")),
        )
        with self.assertRaises(ValueError):
            checker.validate_source_nsc_policy_str(mutated)

    def test_rejects_nsc_debug_overrides(self) -> None:
        mutated = self._mutate(
            self.nsc_path,
            lambda root: self._add_user_trust_anchors(ET.SubElement(root, "debug-overrides")),
        )
        with self.assertRaises(ValueError):
            checker.validate_source_nsc_policy_str(mutated)

    def test_rejects_nsc_removed_domain(self) -> None:
        def mutate(root: ET.Element) -> None:
            dom_cfg = self._require_child(root, "domain-config")
            for child in dom_cfg.findall("domain"):
                if (child.text or "").strip() == "x1.c.lencr.org":
                    dom_cfg.remove(child)
                    return
            raise AssertionError("test setup failed: missing domain x1.c.lencr.org")

        mutated = self._mutate(self.nsc_path, mutate)
        with self.assertRaises(ValueError):
            checker.validate_source_nsc_policy_str(mutated)

    def test_rejects_nsc_include_subdomains_false(self) -> None:
        def mutate(root: ET.Element) -> None:
            dom_cfg = self._require_child(root, "domain-config")
            for child in dom_cfg.findall("domain"):
                if (child.text or "").strip() == "x1.c.lencr.org":
                    child.set("includeSubdomains", "false")
                    return
            raise AssertionError("test setup failed: missing domain x1.c.lencr.org")

        mutated = self._mutate(self.nsc_path, mutate)
        with self.assertRaises(ValueError):
            checker.validate_source_nsc_policy_str(mutated)

    def test_rejects_nsc_missing_domain_config(self) -> None:
        mutated = self._mutate(
            self.nsc_path,
            lambda root: root.remove(self._require_child(root, "domain-config")),
        )
        with self.assertRaises(ValueError):
            checker.validate_source_nsc_policy_str(mutated)


if __name__ == "__main__":
    unittest.main()
