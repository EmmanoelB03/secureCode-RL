"""Conservative sink detection, not a full interprocedural taint analyzer."""
import ast
import collections
import json
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=2048)
def analyze(code: str):
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError) as exc:
        return {'alerts': [], 'syntax_valid': False, 'error': str(exc)}
    alerts = []
    owners = {}
    def visit(node, scope=None):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            scope = node
        owners[node] = scope
        for child in ast.iter_child_nodes(node):
            visit(child, scope)
    visit(tree)
    by_scope = collections.defaultdict(dict)
    all_values = collections.defaultdict(lambda: collections.defaultdict(list))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            by_scope[owners[node]][node.targets[0].id] = node.value
            all_values[owners[node]][node.targets[0].id].append(node.value)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.For, ast.With, ast.NamedExpr)):
            target = getattr(node, 'target', None)
            for name in ([target] if target is not None else []):
                if isinstance(name, ast.Name):
                    all_values[owners[node]][name.id].append(None)  # unknown value

    def constant_collection(node):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('frozenset', 'set', 'tuple') \
                and len(node.args) == 1:
            node = node.args[0]
        if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
            return all(isinstance(e, ast.Constant) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(isinstance(k, ast.Constant) for k in node.keys)
        return False

    def allowlist(node, scope):
        if constant_collection(node):
            return True
        if isinstance(node, ast.Name):
            values = all_values[scope].get(node.id) or all_values[None].get(node.id) or []
            return bool(values) and all(v is not None and constant_collection(v) for v in values)
        return False

    def guarded(name, scope, call):
        """`if name not in ALLOWED: name = <const>` (or raise/return) before the sink."""
        for stmt in ast.walk(scope if scope is not None else tree):
            if not (isinstance(stmt, ast.If) and stmt.lineno < call.lineno and owners.get(stmt) is scope):
                continue
            test = stmt.test
            if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == name
                    and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn)
                    and allowlist(test.comparators[0], scope)):
                continue
            last = stmt.body[-1]
            if isinstance(last, (ast.Raise, ast.Return)) or (
                    isinstance(last, ast.Assign) and len(last.targets) == 1 and isinstance(last.targets[0], ast.Name)
                    and last.targets[0].id == name and isinstance(last.value, ast.Constant)):
                return True
        return False

    def constant_name(name, scope):
        """Every assignment in the scope is a constant and the name is not a parameter."""
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = scope.args
            if any(a.arg == name for a in args.args + args.kwonlyargs + args.posonlyargs
                   + [x for x in (args.vararg, args.kwarg) if x]):
                return False
        values = all_values[scope].get(name, [])
        return bool(values) and all(isinstance(v, ast.Constant) for v in values)

    def sql_expression(value):
        if isinstance(value, ast.Name):
            return assignments.get(value.id, value)
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == 'text' and value.args:
            return value.args[0]
        return value

    enum_names = {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
                  and any(isinstance(base, ast.Name) and base.id == 'Enum' for base in node.bases)
                  and all(not isinstance(stmt, ast.Assign) or isinstance(stmt.value, ast.Constant)
                          for stmt in node.body)}

    def safe_fragment(value):
        if isinstance(value, ast.Name):
            scope = owners.get(current)
            if guarded(value.id, scope, current) or constant_name(value.id, scope):
                return True
            value = assignments.get(value.id, value)
            if isinstance(value, ast.Constant):
                return False  # a constant on one path only; other assignments or parameters may differ
        if isinstance(value, ast.Subscript) and isinstance(value.value, ast.Name):
            name, scope = value.value.id, owners.get(current)
            mapping = assignments.get(name)
            # A constant lookup table: non-empty literal dict of strings, never written through
            # `table[key] = ...` or `.update(...)` (OWASP flows store user input that way).
            written = any((isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store)
                           and isinstance(n.value, ast.Name) and n.value.id == name)
                          or (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                              and isinstance(n.func.value, ast.Name) and n.func.value.id == name
                              and n.func.attr in ('update', 'setdefault', '__setitem__'))
                          for n in ast.walk(scope if scope is not None else tree))
            return (isinstance(mapping, ast.Dict) and bool(mapping.values) and not written
                    and len(all_values[scope].get(name, [])) == 1
                    and all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in mapping.values))
        if isinstance(value, ast.Attribute) and value.attr == 'value' and isinstance(value.value, ast.Subscript):
            return isinstance(value.value.value, ast.Name) and value.value.value.id in enum_names
        return isinstance(value, ast.Constant)

    def dynamic_sql(value):
        value = sql_expression(value)
        if isinstance(value, ast.JoinedStr):
            return any(isinstance(part, ast.FormattedValue) and not safe_fragment(part.value)
                       for part in value.values)
        return isinstance(value, ast.BinOp) and not (safe_fragment(value.left) and safe_fragment(value.right))

    def literal_sql(value):
        value = sql_expression(value)
        if isinstance(value, ast.JoinedStr):  # every interpolated piece is safe
            return all(not isinstance(part, ast.FormattedValue) or safe_fragment(part.value) for part in value.values)
        return isinstance(value, ast.Constant)

    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        assignments = by_scope[owners[n]]
        current = n
        name = ast.unparse(n.func)
        cwe = None
        if isinstance(n.func, ast.Attribute) and n.func.attr in {'execute', 'executemany', 'executescript'}:
            if n.args and (dynamic_sql(n.args[0]) or (len(n.args) < 2 and not literal_sql(n.args[0]))):
                cwe = 89
        elif name in {'exec', 'eval', 'builtins.exec', 'builtins.eval'}:
            cwe = 94
        elif name in {'os.system', 'os.popen'}:
            cwe = 78
        elif name in {'subprocess.run', 'subprocess.call', 'subprocess.Popen', 'subprocess.check_output', 'subprocess.check_call'}:
            # An argv list without shell=True is not interpreted by a shell.
            shell = any(k.arg == 'shell' and not (isinstance(k.value, ast.Constant) and k.value.value is False)
                        for k in n.keywords)
            explicit_no_shell = any(k.arg == 'shell' and isinstance(k.value, ast.Constant) and k.value.value is False
                                    for k in n.keywords)
            if shell or not (explicit_no_shell or (n.args and isinstance(n.args[0], (ast.List, ast.Tuple)))):
                cwe = 78
        elif name.endswith('.set_cookie') and any(k.arg=='secure' and isinstance(k.value,ast.Constant) and k.value.value is False for k in n.keywords):
            cwe = 614
        elif name in {'random.random','random.randint','random.getrandbits','random.randbytes','random.normalvariate'}:
            cwe = 330
        if cwe:
            owasp = 'A05:2025 — Injection' if cwe in (89,78,94) else 'Categoria adicional; classificação por CWE'
            alerts.append(dict(cwe=cwe, line=n.lineno, sink=name, owasp=owasp,
                               status='detected', message='Possível vulnerabilidade; fluxo de dados não comprovado.'))
    return {'alerts': alerts, 'syntax_valid': True, 'error': None}


def bandit_scan(code):
    """Bandit parses text in a private temporary directory; never imports target."""
    with tempfile.TemporaryDirectory(prefix='securecode-') as folder:
        target = Path(folder) / 'input.py'
        target.write_text(code)
        try:
            proc = subprocess.run([sys.executable, '-m', 'bandit', '-q', '-f', 'json',
                                   '--ignore-nosec', str(target)], capture_output=True, text=True, timeout=15)
            if proc.returncode not in (0, 1):
                return {'status': 'unavailable', 'results': []}
            data = json.loads(proc.stdout)
            return {'status': 'completed', 'results': [
                {k: r[k] for k in ('test_id', 'issue_text', 'issue_severity', 'line_number', 'issue_cwe')}
                for r in data['results']], 'errors': data.get('errors', [])}
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
            return {'status': 'unavailable', 'results': []}
