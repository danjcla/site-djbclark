"""Tests for skills/bottom-config/scripts/validate.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import shutil
import sys
import time
import types
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "bottom-config" / "scripts" / "validate.py"


def _j(*parts: str) -> str:
    """Assemble synthetic test strings across multiple arguments."""
    return "".join(parts)


class _FakeSchemaError(Exception):
    pass


class _FakeValidationError:
    def __init__(
        self,
        message: str,
        *,
        validator: str = "type",
        instance: Any = None,
        schema: Any = None,
        absolute_path: tuple[Any, ...] = (),
        schema_path: tuple[Any, ...] = (),
        context: list[_FakeValidationError] | None = None,
    ) -> None:
        self.message = message
        self.validator = validator
        self.instance = instance
        self.schema = schema if schema is not None else {}
        self.absolute_path = list(absolute_path)
        self.schema_path = list(schema_path)
        self.context = list(context) if context else []


class _FakeValidator:
    def __init__(self, schema: Any) -> None:
        if type(schema) is not dict and type(schema) is not bool:
            raise _FakeSchemaError("schema must be dict or bool")
        self.schema = schema

    def _validate(
        self,
        inst: Any,
        sch: Any,
        path: tuple[Any, ...],
        spath: tuple[Any, ...],
    ) -> list[_FakeValidationError]:
        if type(sch) is bool:
            return (
                []
                if sch
                else [
                    _FakeValidationError(
                        "False schema", absolute_path=path, schema_path=spath
                    )
                ]
            )
        if type(sch) is not dict:
            raise _FakeSchemaError("invalid subschema")
        errs: list[_FakeValidationError] = []
        expected_type = sch.get("type")
        if expected_type == "object" and type(inst) is not dict:
            return [
                _FakeValidationError(
                    f"{inst!r} is not of type 'object'",
                    validator="type",
                    instance=inst,
                    schema=sch,
                    absolute_path=path,
                    schema_path=spath + ("type",),
                )
            ]
        if expected_type == "boolean" and type(inst) is not bool:
            return [
                _FakeValidationError(
                    f"{inst!r} is not of type 'boolean'",
                    validator="type",
                    instance=inst,
                    schema=sch,
                    absolute_path=path,
                    schema_path=spath + ("type",),
                )
            ]
        if expected_type == "integer" and type(inst) is not int:
            return [
                _FakeValidationError(
                    f"{inst!r} is not of type 'integer'",
                    validator="type",
                    instance=inst,
                    schema=sch,
                    absolute_path=path,
                    schema_path=spath + ("type",),
                )
            ]
        if expected_type == "string" and type(inst) is not str:
            return [
                _FakeValidationError(
                    f"{inst!r} is not of type 'string'",
                    validator="type",
                    instance=inst,
                    schema=sch,
                    absolute_path=path,
                    schema_path=spath + ("type",),
                )
            ]
        if "anyOf" in sch and type(sch["anyOf"]) is list:
            branch_errs: list[_FakeValidationError] = []
            matched = False
            for idx, sub in enumerate(sch["anyOf"]):
                sub_errs = self._validate(inst, sub, path, (idx,))
                if not sub_errs:
                    matched = True
                    break
                branch_errs.extend(sub_errs)
            if not matched:
                errs.append(
                    _FakeValidationError(
                        f"{inst!r} is not valid under any of the given schemas",
                        validator="anyOf",
                        instance=inst,
                        schema=sch,
                        absolute_path=path,
                        schema_path=spath + ("anyOf",),
                        context=branch_errs,
                    )
                )
        if type(inst) is dict:
            raw_props = sch.get("properties")
            props: dict[Any, Any] = raw_props if type(raw_props) is dict else {}
            if sch.get("additionalProperties") is False:
                extras = [k for k in inst if k not in props]
                if extras:
                    errs.append(
                        _FakeValidationError(
                            f"Additional properties are not allowed ({extras!r} unexpected)",
                            validator="additionalProperties",
                            instance=inst,
                            schema=sch,
                            absolute_path=path,
                            schema_path=spath + ("additionalProperties",),
                        )
                    )
            for k, sub in props.items():
                if k in inst:
                    errs.extend(
                        self._validate(
                            inst[k], sub, path + (k,), spath + ("properties", k)
                        )
                    )
        return errs

    def iter_errors(self, instance: Any) -> list[_FakeValidationError]:
        return self._validate(instance, self.schema, (), ())


def _install_fake_jsonschema_if_missing() -> None:
    if "jsonschema" in sys.modules:
        return
    if importlib.util.find_spec("jsonschema") is not None:
        return
    pkg = types.ModuleType("jsonschema")
    exc_mod = types.ModuleType("jsonschema.exceptions")
    val_mod = types.ModuleType("jsonschema.validators")
    exc_mod.__dict__["SchemaError"] = _FakeSchemaError
    val_mod.__dict__["validator_for"] = lambda _schema: _FakeValidator
    pkg.__dict__["exceptions"] = exc_mod
    pkg.__dict__["validators"] = val_mod
    sys.modules["jsonschema"] = pkg
    sys.modules["jsonschema.exceptions"] = exc_mod
    sys.modules["jsonschema.validators"] = val_mod


def _load_module() -> Any:
    _install_fake_jsonschema_if_missing()
    spec = importlib.util.spec_from_file_location("bottom_config_validate", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bottom_config_validate"] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class _SubStr(str):
    pass


# --- Static hygiene ---


def test_python39_syntax_and_zero_prod_assert() -> None:
    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 9))
    assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))
    assert _j("shell", "=True") not in src
    assert _j("filter=", '"data"') not in src
    assert _j("type:", " ignore") not in src
    assert _j("no", "sec") not in src
    assert _j("adversary", "-verdict") not in src


# --- Validation & HOME / path guards ---


def test_require_exact_str_and_forbidden_chars() -> None:
    assert MOD._require_exact_str("hello", "x") == "hello"
    for bad in (_SubStr("hello"), b"hello", 123, None, "", " lead", "trail "):
        with pytest.raises(ValueError):
            MOD._require_exact_str(bad, "x")
    for ch in (
        "\x00",
        "\t",
        "\n",
        "\r",
        "\x1b",
        "\x07",
        "\x7f",
        "\x85",
        "\x9b",
        "\u200b",
        "\u202e",
        "\ufeff",
        "\ud800",
        "\u2028",
        "\u2029",
    ):
        with pytest.raises(ValueError):
            MOD._require_exact_str("ok" + ch + "val", "x")


def test_validate_home() -> None:
    assert MOD._validate_home("/tmp/a..b") == Path("/tmp/a..b")
    for bad in (
        _SubStr("/tmp/x"),
        "",
        "relative/path",
        "/tmp/../etc",
        "../etc",
        " /tmp/x",
        "/tmp/x ",
        "/tmp/x\x00y",
        "/tmp/x\ty",
        "/tmp/x\ny",
        "/tmp/x\ry",
        "/tmp/x\x1b[31my",
        "/tmp/x\u202ey",
        "/" + "a" * (MOD.MAX_PATH_BYTES + 1),
    ):
        with pytest.raises(ValueError):
            MOD._validate_home(bad)


def test_resolve_home_present_invalid_fails_closed() -> None:
    with (
        mock.patch.dict(os.environ, {"HOME": "relative/bad"}, clear=False),
        pytest.raises(ValueError),
    ):
        MOD._resolve_home()


def test_resolve_home_absent_uses_validated_passwd() -> None:
    env_without_home = {k: v for k, v in os.environ.items() if k != "HOME"}
    fake_pw = types.SimpleNamespace(pw_dir="/tmp/valid..home")
    with (
        mock.patch.dict(os.environ, env_without_home, clear=True),
        mock.patch.object(MOD.pwd, "getpwuid", return_value=fake_pw),
    ):
        assert MOD._resolve_home() == Path("/tmp/valid..home")
    bad_pw = types.SimpleNamespace(pw_dir="../evil")
    with (
        mock.patch.dict(os.environ, env_without_home, clear=True),
        mock.patch.object(MOD.pwd, "getpwuid", return_value=bad_pw),
        pytest.raises(ValueError),
    ):
        MOD._resolve_home()


def test_validate_path_arg() -> None:
    assert MOD._validate_path_arg("bottom.toml", "config") == Path("bottom.toml")
    assert MOD._validate_path_arg("./bottom.toml", "config") == Path("./bottom.toml")
    assert MOD._validate_path_arg("/tmp/a..b/bottom.toml", "config") == Path(
        "/tmp/a..b/bottom.toml"
    )
    for bad in (
        "",
        "   ",
        "/tmp/dir/",
        ".",
        "../a.toml",
        "/tmp/../a.toml",
        "a\x00b.toml",
        "a\nb.toml",
        "a\tb.toml",
    ):
        with pytest.raises(ValueError):
            MOD._validate_path_arg(bad, "config")


# --- Safe file I/O ---


def test_read_regular_file_flags_and_utf8(tmp_path: Path) -> None:
    f = tmp_path / "a..b.toml"
    f.write_text("ok = true\n", encoding="utf-8")
    seen_flags: list[int] = []
    real_open = os.open

    def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        seen_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    with mock.patch.object(MOD.os, "open", side_effect=spy_open):
        assert MOD._read_regular_file_text(f, max_bytes=1024) == "ok = true\n"
    expected = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    assert seen_flags == [expected]


def test_read_regular_file_rejects_symlink_dir_fifo_bad_utf8_and_size(
    tmp_path: Path,
) -> None:
    target = tmp_path / "real.toml"
    target.write_text("x = 1\n", encoding="utf-8")
    link = tmp_path / "link.toml"
    link.symlink_to(target)
    with pytest.raises(OSError):
        MOD._read_regular_file_text(link, max_bytes=1024)

    with pytest.raises(ValueError):
        MOD._read_regular_file_text(tmp_path, max_bytes=1024)

    fifo = tmp_path / "pipe.toml"
    os.mkfifo(str(fifo))
    with pytest.raises(ValueError):
        MOD._read_regular_file_text(fifo, max_bytes=1024)

    bad_utf8 = tmp_path / "bad.toml"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(UnicodeDecodeError):
        MOD._read_regular_file_text(bad_utf8, max_bytes=1024)

    big = tmp_path / "big.toml"
    big.write_text("a" * 100, encoding="utf-8")
    with pytest.raises(ValueError):
        MOD._read_regular_file_text(big, max_bytes=50)

    # Simulate a growing file whose fstat reports st_size=0.
    fake_st = types.SimpleNamespace(st_mode=0o100600, st_size=0)
    with (
        mock.patch.object(MOD.os, "fstat", return_value=fake_st),
        pytest.raises(ValueError),
    ):
        MOD._read_regular_file_text(big, max_bytes=50)


# --- Strict JSON pre-parse gate ---


def test_strict_json_loads_valid_and_surrogate_pair() -> None:
    assert MOD._strict_json_loads('{"a": 1, "emoji": "\\uD83D\\uDE00"}') == {
        "a": 1,
        "emoji": "\U0001f600",
    }
    assert MOD._strict_json_loads("true") is True
    assert MOD._strict_json_loads("false") is False


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e999}',
        '{"x": 1e10000}',
        '{"x": ' + "1" * 65 + "}",
        '{"x": 01}',
        '{"x": 1.}',
        '{"x": 1e}',
        '{"x": "\\uD800"}',
        '{"x": "\\uDC00"}',
        '{"x": "\\uD800\\u0041"}',
        '{"x": "\ud800"}',
        '{"x": "a\x00b"}',
        '{"x": "a\nb"}',
        "[" * 33 + "]" * 33,
        "{" * 33 + "}" * 33,
        '{"a": 1,}',
    ],
)
def test_strict_json_loads_rejects_bad_inputs(raw: str) -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads(raw)


def test_strict_json_loads_limits() -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads('{"a": 1}', max_bytes=4)
    with pytest.raises(ValueError):
        MOD._strict_json_loads('{"a": "\u00e9\u00e9\u00e9"}', max_bytes=10)
    with pytest.raises(ValueError):
        MOD._strict_json_loads("[1, 2, 3, 4]", max_nodes=3)


# --- Strict TOML pre-parse gate ---


def test_strict_toml_loads_valid() -> None:
    sample = (
        "# comment with [ {\n"
        "[processes]\n"
        "split_command = true\n"
        'note = """hello "" world"""""\n'
        "raw = '''a 'b' c'''\n"
        "ratio = 1.5\n"
        "count = 1_000\n"
        "color = 0x123456\n"
        'emoji = "\\U0001F600"\n'
        "[[groups]]\n"
        'name = "dev"\n'
    )
    parsed = MOD._strict_toml_loads(sample)
    assert parsed["processes"]["split_command"] is True
    assert parsed["processes"]["note"] == 'hello "" world""'
    assert parsed["groups"] == [{"name": "dev"}]


@pytest.mark.parametrize(
    "raw",
    [
        "x = inf\n",
        "x = -inf\n",
        "x = nan\n",
        "x = +nan\n",
        "x = 1e999\n",
        "x = 1e-999\n",
        "x = " + "1" * 65 + "\n",
        "x = 0x" + "1" * 260 + "\n",
        'x = "\\uD800"\n',
        'x = "\\U0000DC00"\n',
        'x = "\\U00110000"\n',
        'x = "\ud800"\n',
        'x = "a\x00b"\n',
        'x = "a\x1bb"\n',
        'x = """unterminated\n',
        'x = """too many""""""\n',
        "a = 1\na = 2\n",
        ".".join(f"k{i}" for i in range(34)) + " = 1\n",
        "[" + ".".join(f"k{i}" for i in range(34)) + "]\n",
        "x = " + "[" * 33 + "]" * 33 + "\n",
        "x = " + "{a = " * 33 + "1" + "}" * 33 + "\n",
        "[unclosed\n",
        "[[single_close]\n",
        "x = [1, 2\n",
        "x = }\n",
    ],
)
def test_strict_toml_loads_rejects_bad_inputs(raw: str) -> None:
    with pytest.raises(ValueError):
        MOD._strict_toml_loads(raw)


def test_strict_toml_loads_parser_unavailable_and_post_validate() -> None:
    with (
        mock.patch.object(MOD, "tomllib", None),
        pytest.raises(ValueError, match="TOML parser unavailable"),
    ):
        MOD._strict_toml_loads("a = 1\n")
    with pytest.raises(ValueError):
        MOD._validate_parsed_toml({"x": float("nan")})
    with pytest.raises(ValueError):
        MOD._validate_parsed_toml({"x": 10**65})
    with pytest.raises(ValueError):
        MOD._validate_parsed_toml({"x": object()})
    with pytest.raises(ValueError):
        MOD._strict_toml_loads("a = 1\nb = 2\nc = 3\n", max_nodes=3)


# --- make_strict, leaves, describe, main ---


def test_make_strict_iterative_and_cycle_safe() -> None:
    schema: dict[str, Any] = {
        "properties": {"a": {"type": "integer"}},
        "nested": [
            {"properties": {"b": {"type": "string"}}, "additionalProperties": True}
        ],
        "bad_props": {"properties": "not-a-dict"},
    }
    schema["self"] = schema
    MOD.make_strict(schema)
    assert schema["additionalProperties"] is False
    assert schema["nested"][0]["additionalProperties"] is True
    assert "additionalProperties" not in schema["bad_props"]


def test_leaves_iterative_and_bounded() -> None:
    deep_a = _FakeValidationError(
        "deep A", absolute_path=("processes", "x"), schema_path=(1, "a")
    )
    deep_b = _FakeValidationError(
        "deep B", absolute_path=("processes", "y"), schema_path=(1, "b")
    )
    shallow = _FakeValidationError("shallow", absolute_path=(), schema_path=(0, "a"))
    root = _FakeValidationError("root", context=[shallow, deep_a, deep_b])
    assert [e.message for e in MOD.leaves(root)] == ["deep A", "deep B"]

    cyc = _FakeValidationError("cyc", schema_path=(0,))
    cyc.context = [cyc]
    assert list(MOD.leaves(cyc)) == []

    no_sp = _FakeValidationError("no sp", schema_path=())
    parent = _FakeValidationError("parent", context=[no_sp])
    assert list(MOD.leaves(parent)) == [parent]


def test_describe_caps_unknown_keys_and_skips_huge_difflib() -> None:
    props = {f"opt_{i}": {"type": "boolean"} for i in range(10)}
    inst = {f"bad_{i}": True for i in range(80)}
    err = _FakeValidationError(
        "extra",
        validator="additionalProperties",
        instance=inst,
        schema={"properties": props},
    )
    text = MOD.describe(err)
    assert "... (16 more unknown keys)" in text

    big_props = {f"k{i}": {"type": "boolean"} for i in range(300)}
    big_key = "x" * 200
    err2 = _FakeValidationError(
        "extra",
        validator="additionalProperties",
        instance={big_key: True},
        schema={"properties": big_props},
    )
    t0 = time.monotonic()
    text2 = MOD.describe(err2)
    assert time.monotonic() - t0 < 0.06
    assert "did you mean" not in text2


def test_main_cli_valid_typo_and_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    schema_path = tmp_path / "bottom.json"
    schema_path.write_text(
        json.dumps(
            {
                "type": "object",
                "properties": {
                    "processes": {
                        "anyOf": [
                            {"type": "boolean"},
                            {
                                "type": "object",
                                "properties": {
                                    "table": {
                                        "type": "object",
                                        "properties": {
                                            "split_command": {"type": "boolean"},
                                        },
                                    }
                                },
                            },
                        ]
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    valid_cfg = tmp_path / "ok.toml"
    valid_cfg.write_text("[processes.table]\nsplit_command = true\n", encoding="utf-8")
    assert MOD.main([str(valid_cfg), "--schema", str(schema_path)]) == 0
    out = capsys.readouterr()
    assert out.out == f"ok: {valid_cfg}\n"
    assert out.err == ""

    typo_cfg = tmp_path / "typo.toml"
    typo_cfg.write_text("[processes.table]\nsplit_comand = true\n", encoding="utf-8")
    assert MOD.main([str(typo_cfg), "--schema", str(schema_path)]) == 1
    out = capsys.readouterr()
    assert "unknown key 'split_comand' (did you mean 'split_command'?)" in out.out

    # Hostile unknown key with ANSI escape and synthetic secret must be sanitized.
    fake_tok = _j("g", "hp_", "a1b2c3d4" * 4)
    hostile_cfg = tmp_path / "hostile.toml"
    hostile_cfg.write_text(
        '[processes.table]\n"\\u001b[31m' + fake_tok + '" = true\n',
        encoding="utf-8",
    )
    assert MOD.main([str(hostile_cfg), "--schema", str(schema_path)]) == 1
    out = capsys.readouterr()
    assert "\x1b" not in out.out
    assert fake_tok not in out.out
    assert "[REDACTED]" in out.out

    # Non-object/non-bool schema root -> exit 2.
    bad_schema = tmp_path / "bad.json"
    bad_schema.write_text("[1, 2, 3]", encoding="utf-8")
    assert MOD.main([str(valid_cfg), "--schema", str(bad_schema)]) == 2
    assert "cannot read input:" in capsys.readouterr().err

    # Traversal path -> exit 2.
    assert (
        MOD.main([str(tmp_path / ".." / "ok.toml"), "--schema", str(schema_path)]) == 2
    )
    assert "cannot read input:" in capsys.readouterr().err

    # Invalid HOME with default config -> exit 2.
    with mock.patch.dict(os.environ, {"HOME": "relative/bad"}, clear=False):
        assert MOD.main([]) == 2
    assert "cannot read input:" in capsys.readouterr().err

    # Symlink config -> exit 2.
    sym = tmp_path / "sym.toml"
    sym.symlink_to(valid_cfg)
    assert MOD.main([str(sym), "--schema", str(schema_path)]) == 2
    assert "cannot read input:" in capsys.readouterr().err


# --- Diagnostic redactor delegation & standalone fallback tests ---


def test_sanitize_diagnostic_delegates_to_shared_redactor() -> None:
    expected_path = (REPO_ROOT / "bin" / "diag_redact.py").resolve()
    assert (
        Path(MOD._shared_sanitize_diagnostic.__code__.co_filename).resolve()
        == expected_path
    )
    captured: list[tuple[object, int | None, int | None, bool]] = []

    def _spy(
        value: object,
        *,
        max_len: int | None = None,
        max_bytes: int | None = None,
        single_line: bool = True,
    ) -> str:
        captured.append((value, max_len, max_bytes, single_line))
        return "ok"

    with mock.patch.object(MOD, "_shared_sanitize_diagnostic", side_effect=_spy):
        assert (
            MOD.sanitize_diagnostic(
                "hello", max_len=32, max_bytes=64, single_line=False
            )
            == "ok"
        )
        assert MOD._format_diagnostic("world", max_chars=128) == "ok"
    assert captured == [
        ("hello", 32, 64, False),
        ("world", 128, None, True),
    ]


def test_sanitize_diagnostic_integration_smoke() -> None:
    gh_tok = _j("g", "hp_", "0" * 24)
    sk_tok = _j("sk", "-", "a" * 24)
    pw_val = _j("demo", "pass", "0000")
    user_pw = _j("alice", ":", pw_val)
    curl_u = _j("cur", "l ", "-", "u ", user_pw, " https://example.com")
    curl_long = _j("cur", "l ", "--", "us", "er ", user_pw, " https://example.com")

    cases = [
        (_j("\x1b[31mError\x1b[0m ", gh_tok), gh_tok),
        (_j("Authori", "zation: ", "Bea", "rer ", sk_tok), sk_tok),
        (_j("https://", user_pw, "@example.com/path"), pw_val),
        (curl_u, pw_val),
        (curl_long, pw_val),
    ]
    for raw, needle in cases:
        cleaned = MOD.sanitize_diagnostic(raw)
        assert needle not in cleaned, f"leaked {needle!r} in {cleaned!r}"
        assert "[REDACTED]" in cleaned
        assert MOD.sanitize_diagnostic(cleaned) == cleaned

    raw_ctrl = (
        "a\x1b[31mred\x1b[0m\x1b]52;c;QUJD\x07 \x9b32m \x9d0;t\x9c"
        " \u202e \u200b \ufeff \ud800 \x00 \x7f\nb\tc\r\nd\u2028e\u2029f"
    )
    cleaned_ctrl = MOD.sanitize_diagnostic(raw_ctrl, single_line=False)
    assert cleaned_ctrl == MOD.sanitize_diagnostic(cleaned_ctrl, single_line=False)
    for bad in (
        "\x1b",
        "\x9b",
        "\x9d",
        "\x07",
        "\x9c",
        "\u202e",
        "\u200b",
        "\ufeff",
        "\ud800",
        "\x00",
        "\x7f",
        "\r",
        "\u2028",
        "\u2029",
    ):
        assert bad not in cleaned_ctrl

    benign = [
        _j("git", "@github.com:org/repo.git"),
        "https://example.com/@alice/post",
        _j("mail", "to:alice@example.com"),
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "[REDACTED]",
        "unknown key 'split_comand' (did you mean 'split_command'?)",
        "Basic auth failed",
        "Digest mismatch",
        "token expired",
    ]
    for sample in benign:
        assert MOD.sanitize_diagnostic(sample) == sample

    formatted = MOD._format_diagnostic("x" * 2040 + f" {gh_tok}", max_chars=2048)
    assert len(formatted) <= 2048
    assert gh_tok not in formatted
    assert not formatted.endswith("[REDA...")


def _load_isolated_validate(script_path: Path, mod_name: str) -> types.ModuleType:
    _install_fake_jsonschema_if_missing()
    saved_path = list(sys.path)
    saved_mod = sys.modules.pop("diag_redact", None)
    bin_dir = str((REPO_ROOT / "bin").resolve())
    try:
        sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != Path(bin_dir)]
        spec = importlib.util.spec_from_file_location(mod_name, script_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path[:] = saved_path
        sys.modules.pop("diag_redact", None)
        if saved_mod is not None:
            sys.modules["diag_redact"] = saved_mod


def test_isolated_fallback_quoted_secrets_and_skill_everywhere_resolution(
    tmp_path: Path,
) -> None:
    copied_script = tmp_path / "isolated" / "scripts" / "validate.py"
    copied_script.parent.mkdir(parents=True)
    shutil.copy2(SCRIPT_PATH, copied_script)

    iso = _load_isolated_validate(copied_script, "validate_isolated_fallback")
    assert iso._shared_sanitize_diagnostic is iso._fallback_sanitize_diagnostic

    sec_val = _j("demo", "secret", "0000")
    gh_tok = _j("g", "hp_", "0" * 24)
    sk_tok = _j("sk", "-", "a" * 24)
    cases = [
        (_j("Bea", "rer ", '"', sec_val, '"'), sec_val),
        (_j("Bea", "rer ", "'", sec_val, "'"), sec_val),
        (_j("Bea", "rer ", '\\"', sec_val, '\\"'), sec_val),
        (_j("Bea", "rer ", '"', sec_val), sec_val),
        (_j("Bea", "rer ", "'", sec_val), sec_val),
        (_j("Bea", "rer ", '\\"', sec_val), sec_val),
        (_j("tok", "en=", '"', sec_val, '"'), sec_val),
        (_j("tok", "en=", "'", sec_val, "'"), sec_val),
        (_j("tok", "en=", '"', sec_val), sec_val),
        (_j("tok", "en=", "'", sec_val), sec_val),
        (_j('{\\"', "tok", "en", '\\": \\"', sec_val, '\\"}'), sec_val),
        (_j('{\\"', "tok", "en", '\\": \\"', sec_val), sec_val),
        (_j('{"', "api_key", '": "', sec_val, '"}'), sec_val),
        (_j("https://", "alice:", sec_val, "@example.com/path"), sec_val),
        (_j("\x1b[31m", gh_tok, "\x1b[0m"), gh_tok),
        (sk_tok, sk_tok),
    ]
    for raw, needle in cases:
        cleaned = iso.sanitize_diagnostic(raw)
        assert needle not in cleaned, (
            f"fallback leaked {needle!r} in {cleaned!r} from {raw!r}"
        )
        assert "[REDACTED]" in cleaned
        assert iso.sanitize_diagnostic(cleaned) == cleaned

    assert (
        iso.sanitize_diagnostic("https://example.com/@alice/post")
        == "https://example.com/@alice/post"
    )
    assert iso.sanitize_diagnostic("exit code=0 status=ok") == "exit code=0 status=ok"
    trunc = iso.sanitize_diagnostic("x" * 16 + " " + gh_tok, max_len=24)
    assert len(trunc) <= 24
    assert gh_tok not in trunc
    assert not trunc.endswith("[REDA...")

    # Bounded URL scheme / Bearer regexes stay linear on adversarial inputs.
    for payload in (
        "a" * 50000 + "://x",
        "https://" * 4000 + "@",
        "Bearer " + "x" * 50000,
    ):
        t0 = time.perf_counter()
        out = iso.sanitize_diagnostic(payload, max_len=128)
        assert time.perf_counter() - t0 < 0.1
        assert len(out) <= 128

    # Relative .skill-everywhere source= must be rejected.
    marker = copied_script.parents[1] / ".skill-everywhere"
    marker.write_text("source=relative/skills/bottom-config\n", encoding="utf-8")
    iso_rel = _load_isolated_validate(copied_script, "validate_isolated_rel_marker")
    assert iso_rel._shared_sanitize_diagnostic is iso_rel._fallback_sanitize_diagnostic

    # Symlink .skill-everywhere marker must be rejected.
    real_marker = tmp_path / "real_marker"
    real_marker.write_text(
        f"source={REPO_ROOT / 'skills' / 'bottom-config'}\n", encoding="utf-8"
    )
    marker.unlink()
    marker.symlink_to(real_marker)
    iso_sym = _load_isolated_validate(copied_script, "validate_isolated_sym_marker")
    assert iso_sym._shared_sanitize_diagnostic is iso_sym._fallback_sanitize_diagnostic

    # Valid absolute .skill-everywhere source= resolves bin/diag_redact.py.
    marker.unlink()
    marker.write_text(
        f"source={REPO_ROOT / 'skills' / 'bottom-config'}\n", encoding="utf-8"
    )
    iso_abs = _load_isolated_validate(copied_script, "validate_isolated_abs_marker")
    expected_path = (REPO_ROOT / "bin" / "diag_redact.py").resolve()
    assert (
        Path(iso_abs._shared_sanitize_diagnostic.__code__.co_filename).resolve()
        == expected_path
    )
