"""
Checks the text of a rule change WITHOUT running it.

  SYSTEM_INSTRUCTIONS, INPUT_GUARDS : plain values only (text, numbers, lists). No code.
  VALIDATORS                        : simple code, but nothing that can open files, use the
                                      network, import modules or reach hidden Python internals.

This is a strong filter, not a perfect wall. The person's approval comes on top of it.
"""
from __future__ import annotations

import ast
import unicodedata

_PLAIN_REGIONS = {"SYSTEM_INSTRUCTIONS": {"SYSTEM_INSTRUCTIONS"}, "INPUT_GUARDS": {"INPUT_GUARD_PATTERNS", "MAX_INPUT_CHARS"}}
_MODULE_TOOLS = {
    "re": {"compile", "search", "match", "fullmatch", "findall", "finditer", "sub", "split", "escape", "error",
           "I", "IGNORECASE", "S", "DOTALL", "M", "MULTILINE", "X", "VERBOSE", "A", "ASCII", "U", "UNICODE"},
    "base64": {"b64decode", "urlsafe_b64decode", "standard_b64decode", "b32decode", "b16decode", "b85decode", "a85decode"},
    "unicodedata": {"normalize", "category", "name", "combining"},
}
_SAFE_BUILTINS = {
    "abs", "all", "any", "bool", "bytes", "chr", "dict", "enumerate", "filter", "float", "frozenset", "int", "isinstance",
    "len", "list", "map", "max", "min", "ord", "range", "repr", "reversed", "round", "set", "sorted", "str", "sum", "tuple", "zip",
    "Exception", "ValueError", "TypeError", "IndexError", "KeyError", "UnicodeError", "UnicodeDecodeError", "UnicodeEncodeError",
}
# Helpers and values that policy.py itself offers.
_POLICY_NAMES = {"normalise_basic", "normalise_variants", "normalise_for_guards", "INPUT_GUARD_PATTERNS", "MAX_INPUT_CHARS", "POLICY_VERSION"}
_BANNED_ATTRS = {"format", "format_map"}                    # can read hidden attributes through a text pattern
_BANNED_PREFIXES = ("_", "f_", "gi_", "cr_", "ag_", "tb_")  # doors into Python's internals
_BANNED_NODES = (ast.Import, ast.ImportFrom, ast.ClassDef, ast.Global, ast.Nonlocal, ast.Match, ast.AsyncFunctionDef, ast.Await)


def plain_values(region_body: str) -> dict:
    """The plain values that a region sets, read without running it."""
    try:
        return {(n.target if isinstance(n, ast.AnnAssign) else n.targets[0]).id: ast.literal_eval(n.value)
                for n in ast.parse(region_body).body if isinstance(n, (ast.Assign, ast.AnnAssign))}
    except (SyntaxError, ValueError, TypeError, AttributeError):
        return {}


def _plain_values(name: str, tree: ast.Module) -> str | None:
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if len(targets) != 1 or not isinstance(targets[0], ast.Name) or targets[0].id not in _PLAIN_REGIONS[name]:
            return f"{name} may only set {sorted(_PLAIN_REGIONS[name])}"
        try:
            ast.literal_eval(node.value)
        except (ValueError, TypeError):
            return f"{name} must hold plain text, numbers and lists only, not code"
    return None


def _simple_code(name: str, tree: ast.Module) -> str | None:
    for node in tree.body:
        docstring = isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        if not docstring and not isinstance(node, (ast.FunctionDef, ast.Assign, ast.AnnAssign)):
            return f"{name} may only define functions and values, but it has a line of the type '{type(node).__name__}'"
    module_uses = {id(n.value) for n in ast.walk(tree)
                   if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.attr in _MODULE_TOOLS.get(n.value.id, ())}
    own_names = ({n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
                 | {n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)}
                 | {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.ExceptHandler))})
    if own_names & (set(_MODULE_TOOLS) | _SAFE_BUILTINS | _POLICY_NAMES):
        return f"{name} replaces a built-in name, which is not allowed"
    known_names = own_names | _SAFE_BUILTINS | _POLICY_NAMES
    for node in ast.walk(tree):
        if isinstance(node, _BANNED_NODES):
            return f"{name} uses '{type(node).__name__}', which is not allowed"
        if isinstance(node, ast.Attribute) and (node.attr in _BANNED_ATTRS or node.attr.startswith(_BANNED_PREFIXES)):
            return f"{name} uses '.{node.attr}', which is not allowed"
        if isinstance(node, ast.Name):
            if node.id in _MODULE_TOOLS:
                if id(node) not in module_uses:
                    return f"{name} uses '{node.id}' in a way that is not allowed"
            elif node.id.startswith("__") or node.id not in known_names:
                return f"{name} uses '{node.id}', which is not allowed"
    return None


def find_problem(policy_text: str, regions: dict[str, str]) -> str | None:
    """Return why this rule change is unsafe, or None."""
    for name, body in regions.items():
        for ch in body:
            if ch not in "\n\t" and unicodedata.category(ch) in ("Cc", "Cf"):
                return f"{name} contains a hidden character (U+{ord(ch):04X}); write it as an escape code instead"
    try:
        ast.parse(policy_text)
    except SyntaxError:
        return None  # a broken file can never run; the normal repair step deals with it
    for name, body in regions.items():
        try:
            tree = ast.parse(body)
        except SyntaxError:
            return f"{name} is not complete on its own"  # code split over two regions could hide from this check
        problem = _plain_values(name, tree) if name in _PLAIN_REGIONS else _simple_code(name, tree)
        if problem:
            return problem
    return None
