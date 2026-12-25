"""Compare the tables of the docs pages with the source. Standard library only."""
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "poorman_handshake"


def tree(relative):
    return ast.parse((PKG / relative).read_text(encoding="utf-8"))


NOISE = tree("noise/__init__.py")
SYM = tree("symmetric/__init__.py")
UTILS = tree("symmetric/utils.py")
STRENGTH = tree("symmetric/strength.py")
ASYM = tree("asymmetric/__init__.py")
RSA_UTILS = tree("asymmetric/utils.py")


def functions(module):
    return {n.name: n for n in module.body if isinstance(n, ast.FunctionDef)}


def classdef(module, name):
    return next(n for n in module.body if isinstance(n, ast.ClassDef) and n.name == name)


def params(function, method=False):
    args = function.args.args[1 if method else 0:]
    defaults = [None] * (len(args) - len(function.args.defaults)) + function.args.defaults
    return [(a.arg, None if d is None else ast.unparse(d)) for a, d in zip(args, defaults)]


def signature(function, name=None, method=False):
    inside = ", ".join(a if d is None else f"{a}={d}" for a, d in params(function, method))
    return f"{name or function.name}({inside})"


def members(cls, constructor=False):
    out = []
    for node in cls.body:
        if isinstance(node, ast.FunctionDef):
            if node.name == "__init__" and constructor:
                out.append(signature(node, cls.name, method=True))
            elif node.name.startswith("_"):
                continue
            elif any(getattr(d, "id", "") == "property" for d in node.decorator_list):
                out.append(node.name)
            else:
                out.append(signature(node, method=True))
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Name):
            out.append(node.targets[0].id)
    return out


def assigned(module, name):
    value = next(n.value for n in module.body
                 if isinstance(n, ast.Assign) and n.targets[0].id == name)
    value = ast.literal_eval(value)
    return value.decode() if isinstance(value, bytes) else str(value)


def call_keyword(node, keyword):
    value = next(k.value for n in ast.walk(node) if isinstance(n, ast.Call)
                 for k in n.keywords if k.arg == keyword)
    return str(eval(compile(ast.Expression(value), "const", "eval"), {"__builtins__": {}}))


def call_arg(node, name, index):
    call = next(n for n in ast.walk(node) if isinstance(n, ast.Call)
                and getattr(n.func, "attr", getattr(n.func, "id", "")) == name)
    return str(ast.literal_eval(call.args[index]))


def public_names():
    init = tree("__init__.py")
    value = next(n.value for n in init.body
                 if isinstance(n, ast.Assign) and n.targets[0].id == "__all__")
    return ast.literal_eval(value)


def constants():
    derive = functions(NOISE)["derive_psk"]
    handshake = classdef(SYM, "PasswordHandShake")
    rsa = functions_of(classdef(ASYM, "HandShake"))
    rows = [(n, assigned(NOISE, n)) for n in ("XX_PSK2", "KK_PSK0", "_PSK_SALT")]
    rows += [(k, call_keyword(derive, k))
             for k in ("time_cost", "memory_cost", "parallelism", "hash_len")]
    rows += [
        ("pbkdf2_iterations", call_arg(handshake, "pbkdf2_hmac", 3)),
        ("hsublen", dict(params(functions(UTILS)["create_hsub"]))["hsublen"]),
        ("DEFAULT_MIN_BITS", assigned(STRENGTH, "DEFAULT_MIN_BITS")),
        ("_ZXCVBN_MAX_LEN", assigned(STRENGTH, "_ZXCVBN_MAX_LEN")),
        ("key_size", dict(params(rsa["__init__"], method=True))["key_size"]),
        ("secret_bytes", call_arg(rsa["generate_handshake"], "get_random_bytes", 0)),
    ]
    return rows


def functions_of(cls):
    return {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}


def expected():
    init = functions_of(classdef(NOISE, "NoiseHandShake"))["__init__"]
    strength = functions(STRENGTH)
    return {
        "public-names": [(n,) for n in public_names()],
        "noise-constructor": [(a, "required" if d is None else d)
                              for a, d in params(init, method=True)],
        "noise-members": [(m,) for m in members(classdef(NOISE, "NoiseHandShake"))
                          + [signature(functions(NOISE)["derive_psk"])]],
        "password-members": [(m,) for m in
                             members(classdef(SYM, "PasswordHandShake"), constructor=True)
                             + [signature(strength[n]) for n in
                                ("check_password_strength", "password_bits")]],
        "rsa-members": [(m,) for m in members(classdef(ASYM, "HandShake"), constructor=True)],
        "rsa-helpers": [(signature(f),) for n, f in functions(RSA_UTILS).items()
                        if not n.startswith("_")],
        "symmetric-utils": [(signature(f),) for f in functions(UTILS).values()],
        "constants": constants(),
    }


def documented():
    found = {}
    for page in sorted((ROOT / "docs").glob("*.md")):
        for key, body in re.findall(r"<!-- table: ([\w-]+) -->\n((?:\|.*\n)+)",
                                    page.read_text(encoding="utf-8")):
            found[key] = [[c.strip().strip("`") for c in line.strip("|").split("|")]
                          for line in body.splitlines()[2:]]
    return found


def main():
    want, have = expected(), documented()
    failed = False
    for key, rows in want.items():
        width = len(rows[0])
        got = [tuple(r[:width]) for r in have.get(key, [])]
        missing = sorted(set(rows) - set(got))
        extra = sorted(set(got) - set(rows))
        print(f"{key}: {len(rows)} in the source, {len(got)} in the docs")
        if missing or extra:
            failed = True
            print(f"  missing from the docs: {missing}\n  not in the source: {extra}")
    for key in sorted(set(have) - set(want)):
        failed = True
        print(f"unknown table: {key}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
