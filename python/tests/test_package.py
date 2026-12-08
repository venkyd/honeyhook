# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""The package as a whole: what it exports, and that the stubs match it."""

import ast
import importlib.resources
import inspect
import pathlib

import honeyhook
from honeyhook import _honeyhook

import typing_usage


def test_exports() -> None:
    assert sorted(honeyhook.__all__) == sorted(
        name for name in dir(_honeyhook) if not name.startswith("_") or name == "__version__"
    )
    for name in honeyhook.__all__:
        assert getattr(honeyhook, name) is getattr(_honeyhook, name)
    assert honeyhook.__version__.count(".") == 2
    assert honeyhook.OCSF_VERSION == "1.3.0"


def test_package_ships_its_type_information() -> None:
    files = importlib.resources.files("honeyhook")
    assert files.joinpath("py.typed").is_file()
    assert files.joinpath("_honeyhook.pyi").is_file()


def stub_members() -> dict[str, set[str]]:
    """The classes in the stub file, each with its public methods and properties."""
    source = importlib.resources.files("honeyhook").joinpath("_honeyhook.pyi").read_text()
    members: dict[str, set[str]] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef):
            members[node.name] = {
                item.name
                for item in node.body
                if isinstance(item, ast.FunctionDef) and (not item.name.startswith("_") or item.name == "__len__")
            }
    return members


def test_stubs_list_exactly_what_the_module_has() -> None:
    for name, declared in stub_members().items():
        cls = getattr(_honeyhook, name)
        if issubclass(cls, BaseException):
            continue
        actual = {member for member in vars(cls) if not member.startswith("_") or member == "__len__"}
        assert declared == actual, name


def test_the_stub_of_ocsf_alert_has_the_signature_the_module_has() -> None:
    source = importlib.resources.files("honeyhook").joinpath("_honeyhook.pyi").read_text()
    (stub,) = [
        node for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name == "ocsf_alert"
    ]
    arguments = stub.args
    assert not arguments.posonlyargs and not arguments.vararg and not arguments.kwarg
    declared = [(argument.arg, "positional", None) for argument in arguments.args]
    declared += [
        (argument.arg, "keyword", None if default is None else ast.unparse(default))
        for argument, default in zip(arguments.kwonlyargs, arguments.kw_defaults)
    ]
    actual = [
        (
            parameter.name,
            "keyword" if parameter.kind is parameter.KEYWORD_ONLY else "positional",
            None if parameter.default is parameter.empty else repr(parameter.default),
        )
        for parameter in inspect.signature(_honeyhook.ocsf_alert).parameters.values()
    ]
    assert declared == actual


def test_typing_usage_runs(tmp_path: pathlib.Path) -> None:
    typing_usage.main(tmp_path)
