"""V2 transformations. Labels and case IDs are never consulted."""
import ast
from functools import lru_cache

from backend.app.transformations.sql import transform as sql_transform

FIX_ACTIONS = (0, 1, 2, 5, 6)
CWES = (89, 78, 94, 614, 330)
SCOPES = {0: 'SQLite parameter binding',
          1: 'Value quoted with shlex.quote inside a POSIX shell command; cmd.exe quoting not certified',
          2: 'eval() restricted to Python literals with ast.literal_eval; exec() is never rewritten',
          5: 'Cookie Secure attribute (requires HTTPS)',
          6: 'OS-backed randomness for 32 bytes; token handling not certified'}


def _echo_fstring(node):
    """f"echo {name}" with a plain name: the only command template in the corpus."""
    return (isinstance(node, ast.JoinedStr) and len(node.values) == 2
            and isinstance(node.values[0], ast.Constant) and node.values[0].value == 'echo '
            and isinstance(node.values[1], ast.FormattedValue) and isinstance(node.values[1].value, ast.Name)
            and node.values[1].conversion == -1 and node.values[1].format_spec is None)


def _binds(tree, name):
    return any((isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store))
               or (isinstance(n, ast.arg) and n.arg == name)
               or (isinstance(n, (ast.Import, ast.ImportFrom)) and any((a.asname or a.name) == name for a in n.names))
               for n in ast.walk(tree))


def _command_edits(tree):
    """Quote the shell-interpreted value: f"echo {bar}" -> f"echo {shlex.quote(bar)}".

    Only inside a function body that imports subprocess and runs the string
    through a shell (``shell=True`` or an argv starting a shell with ``-c``).
    """
    if _binds(tree, 'shlex'):
        return []
    found = []
    for parent in ast.walk(tree):
        body = getattr(parent, 'body', None)
        if not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)) or not isinstance(body, list):
            continue
        imports = [s for s in body if isinstance(s, ast.Import) and ast.unparse(s) == 'import subprocess']
        runs = [n for n in ast.walk(parent) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'subprocess.run'
                and n.args and isinstance(n.args[0], ast.Name)]
        if len(imports) != 1 or not runs:
            continue
        shell_words = {n.value for n in ast.walk(parent) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        sites = []
        for run in runs:
            target = run.args[0].id
            shell = any(k.arg == 'shell' and isinstance(k.value, ast.Constant) and k.value.value is True
                        for k in run.keywords)
            for node in ast.walk(parent):
                if (shell and isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name)
                        and node.target.id == target and _echo_fstring(node.value)):
                    sites.append(node.value)
                elif (not shell and {'sh', '-c'} <= shell_words and isinstance(node, ast.Call)
                      and ast.unparse(node.func) == f'{target}.append' and len(node.args) == 1
                      and _echo_fstring(node.args[0])):
                    sites.append(node.args[0])
        if sites:
            found.append((imports[0], 'import subprocess, shlex'))
            found += [(site, f'f"echo {{shlex.quote({site.values[1].value.id})}}"') for site in sites]
    return found


def _code_edits(tree):
    """eval(name) -> ast.literal_eval(name), adding ``import ast`` after the first module import."""
    if _binds(tree, 'eval'):
        return []
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
             and n.func.id == 'eval' and len(n.args) == 1 and not n.keywords and isinstance(n.args[0], ast.Name)]
    if not calls:
        return []
    found = [(call.func, 'ast.literal_eval') for call in calls]
    has_ast = any(isinstance(n, ast.Import) and any(a.name == 'ast' and a.asname is None for a in n.names)
                  for n in tree.body)
    if not has_ast:
        if _binds(tree, 'ast'):
            return []
        anchor = next((n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))), None)
        if anchor is None:
            return []
        found.append((anchor, ast.unparse(anchor) + '\nimport ast'))
    return found


def edits(tree, action):
    """Return restricted expression replacements, preserving all surrounding text."""
    if action == 1:
        return _command_edits(tree)
    if action == 2:
        return _code_edits(tree)
    found = []
    for parent in ast.walk(tree):
        body = getattr(parent, 'body', None)
        if not isinstance(body, list):
            continue
        for i, statement in enumerate(body):
            if action == 5 and isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                call = statement.value
                if ast.unparse(call.func) != 'RESPONSE.set_cookie' or call.keywords is None:
                    continue
                # Require the inspected Flask response constructor immediately before.
                if i == 0 or ast.unparse(body[i-1]) != 'RESPONSE = make_response(RESPONSE)':
                    continue
                if not any(isinstance(n, ast.ImportFrom) and n.module == 'flask'
                           and any(a.name == 'make_response' and a.asname is None for a in n.names)
                           for n in body[:i]):
                    continue
                if any(k.arg is None for k in call.keywords):
                    continue
                for keyword in call.keywords:
                    if keyword.arg == 'secure' and isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
                        found.append((keyword.value, 'True'))
            elif action == 6:
                if not any(isinstance(n, ast.Import) and any(a.name == 'random' and a.asname is None for a in n.names) for n in body[:i]):
                    continue
                # Refuse rebinding of random in this scope, including parameters.
                if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(a.arg == 'random' for a in ast.walk(parent.args) if isinstance(a, ast.arg)):
                    continue
                if any(isinstance(n, ast.Name) and n.id == 'random' and isinstance(n.ctx, ast.Store) for s in body for n in ast.walk(s)):
                    continue
                # Only simple assignments; never rewrite arbitrary calls in other scopes.
                if not isinstance(statement, ast.Assign):
                    continue
                for call in ast.walk(statement.value):
                    if isinstance(call, ast.Call) and ast.unparse(call) == 'random.randbytes(32)':
                        found.append((call, 'random.SystemRandom().randbytes(32)'))
    return found


@lru_cache(maxsize=2048)
def transform(code, action):
    if action == 0:
        return sql_transform(code, action)
    if action not in FIX_ACTIONS:
        return dict(status='unsupported', code=code, changes=0, reason='Ação sem transformação.')
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return dict(status='incompatible', code=code, changes=0, reason='Sintaxe incompatível.')
    replacements = edits(tree, action)
    if not replacements:
        return dict(status='incompatible', code=code, changes=0, reason='Padrão restrito não encontrado.')
    offsets = [0]
    for line in code.encode().splitlines(keepends=True):
        offsets.append(offsets[-1]+len(line))
    data = code.encode()
    for node, replacement in sorted(replacements, key=lambda e: (e[0].lineno,e[0].col_offset), reverse=True):
        start = offsets[node.lineno-1]+node.col_offset
        end = offsets[node.end_lineno-1]+node.end_col_offset
        data = data[:start]+replacement.encode()+data[end:]
    return dict(status='proposed', code=data.decode(), changes=len(replacements), reason=SCOPES[action])


@lru_cache(maxsize=2048)
def applicable(code):
    return tuple(a for a in FIX_ACTIONS if transform(code,a)['status']=='proposed')
