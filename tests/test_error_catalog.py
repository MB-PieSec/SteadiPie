#!/usr/bin/env python3
"""D6: every daemon error code and reply_error message appears in the catalog,
and every catalog mapping has non-empty reason + fix text."""
import ast
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
doc = (root / "docs/ERROR_CATALOG.md").read_text()
proto = (root / "include/mw/ipc_proto.h").read_text()
main = (root / "src/daemon/main.c").read_text()
client = (root / "src/ui/daemon_client.c").read_text()
cmake = (root / "CMakeLists.txt").read_text()
product_name = re.search(r'^set\(MW_PRODUCT_NAME "([^"]+)"\)',
                         cmake, re.M).group(1)
product_slug = re.search(r'^set\(MW_PRODUCT_SLUG "([^"]+)"\)',
                         cmake, re.M).group(1)

TOKEN_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"|MW_PRODUCT_NAME|MW_PRODUCT_SLUG|'
    r'MW_UI_DISARM_CMD')

def c_string(expr):
    out = ""
    pos = 0
    for match in TOKEN_RE.finditer(expr):
        if expr[pos:match.start()].strip():
            raise ValueError(f"unexpected token in {expr!r}")
        tok = match.group(0)
        if tok == "MW_PRODUCT_NAME":
            out += product_name
        elif tok == "MW_PRODUCT_SLUG":
            out += product_slug
        elif tok == "MW_UI_DISARM_CMD":
            out += product_slug + "ctl disarm"
        else:
            out += ast.literal_eval(tok)
        pos = match.end()
    if expr[pos:].strip():
        raise ValueError(f"unexpected token in {expr!r}")
    return out

errors = []
for name, val in re.findall(r'#define\s+(MW_IPC_CODE_[A-Z0-9_]+)\s+"([^"]+)"', proto):
    if f"`{val}`" not in doc:
        errors.append(f"wire code {name}={val} missing from catalog")
errh = (root / "include/mw/err.h").read_text()
body = errh[errh.index("typedef enum mw_err"):errh.index("} mw_err;")]
for val in re.findall(r'\b(MW_ERR_[A-Z0-9_]+)\b', body):
    if f"`{val}`" not in doc:
        errors.append(f"local error {val} missing from catalog")

msgs = set()
for m in re.finditer(r'(?<!code\()reply_error\s*\([^;]*?\)\s*;', main, re.S):
    for lit in re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(0)):
        msgs.add(lit)
for msg in sorted(msgs):
    if f"`{msg}`" not in doc:
        errors.append(f"daemon reply_error message missing from catalog: {msg}")

start = client.index("static const msg_fix message_fixes[] = {")
end = client.index("};", start)
atom = (r'(?:"(?:[^"\\]|\\.)*"|MW_PRODUCT_NAME|MW_PRODUCT_SLUG|'
        r'MW_UI_DISARM_CMD)')
field = rf'((?:{atom}\s*)+)'
raw_pairs = re.findall(
    r'\{\s*' + field + r',\s*' + field + r',\s*' + field + r'\s*\}',
    client[start:end], re.S)
if len(raw_pairs) != len(re.findall(r"^    \{", client[start:end],
                                  re.M)):
    errors.append("message_fixes entries failed to parse")
try:
    pairs = [(c_string(a), c_string(b), c_string(c))
             for a, b, c in raw_pairs]
except ValueError as exc:
    pairs = []
    errors.append(f"message_fixes parse error: {exc}")
if len(pairs) < 50:
    errors.append("message_fixes table unexpectedly small")
for needle, reason, fix in pairs:
    if not needle or not reason or not fix or "operation failed" in (reason + fix).lower():
        errors.append(f"bad mapping: {needle!r}")
for msg in sorted(msgs):
    if not any(needle in msg for needle, _, _ in pairs):
        errors.append(f"no mapped reason/fix for daemon message: {msg}")

if errors:
    print("error catalog: failed")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print(f"error catalog: all checks passed ({len(msgs)} daemon detail messages)")
