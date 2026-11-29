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
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            by_scope[owners[node]][node.targets[0].id] = node.value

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
            value = assignments.get(value.id, value)
        if isinstance(value, ast.Subscript) and isinstance(value.value, ast.Name):
            mapping = assignments.get(value.value.id)
            return isinstance(mapping, ast.Dict) and all(isinstance(v, ast.Constant) and
                                                          isinstance(v.value, str) for v in mapping.values)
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
        return isinstance(sql_expression(value), ast.Constant)

    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        assignments = by_scope[owners[n]]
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
