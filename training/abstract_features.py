"""Style-independent token abstraction for the vulnerability classifier.

The word TF-IDF over cleaned source learned the OWASP Benchmark style:
identifiers, route names, literal text and boilerplate shared by generated
files.  This representation keeps only what is plausibly transferable across
projects:

* Python keywords, operators and builtins;
* names from a fixed vocabulary of security-relevant APIs (sinks, sources,
  sanitizers, randomness and cookie APIs);
* attribute names after ``.`` only when they are in that vocabulary;
* every other identifier becomes ``ID``;
* strings become a coarse category (``STR``, ``SQLSTR``, ``SQLPARAM``,
  ``CMDSTR``, ``FSTR``...), numbers become ``NUM``.

Comments and docstrings are dropped.  Tokenization is tolerant: a snippet that
stops tokenizing midway keeps the tokens read so far, so partial functions are
still classified instead of rejected.  No dataset code is executed.
"""
import builtins
import io
import keyword
import re
import tokenize

SECURITY_VOCABULARY = frozenset('''
execute executemany executescript cursor connect commit raw text sqlite3 psycopg2 pymysql mysql
sqlalchemy query filter where extra
os system popen spawn spawnl spawnv execl execv execvp subprocess run call check_call check_output
Popen shell shlex quote split commands getoutput getstatusoutput
eval exec compile literal_eval ast __import__ importlib import_module getattr setattr
pickle loads load yaml safe_load marshal
random randint randrange choice choices random uniform getrandbits shuffle sample seed
secrets token_hex token_bytes token_urlsafe randbits SystemRandom urandom uuid4
set_cookie cookie cookies secure httponly samesite max_age session
request args form values get_json json data headers params input environ argv
format join replace escape escape_string html sanitize validate isdigit isalnum isnumeric
int float bool str re match fullmatch search compile
'''.split())

SQL = re.compile(r'\b(select|insert|update|delete|from|where|values|create\s+table|drop|union)\b', re.I)
PLACEHOLDER = re.compile(r'(\?|%s|:\w+|%\(\w+\)s)')
COMMAND = re.compile(r'\b(ls|cat|echo|ping|rm|sh|bash|grep|nslookup|curl|wget|cmd)\b')
FORMAT_MARK = re.compile(r'%[sdr]|\{[^}]*\}')
BUILTINS = frozenset(dir(builtins))
STRING_PREFIX = re.compile(r'^[rbuRBUfF]*')


def _string_category(token):
    prefix = STRING_PREFIX.match(token).group(0).lower()
    body = token[len(prefix):].strip('\'"')
    parts = []
    if 'f' in prefix:
        parts.append('FSTR')
    if SQL.search(body):
        parts.append('SQLPARAM' if PLACEHOLDER.search(body) and 'f' not in prefix else 'SQLSTR')
    elif COMMAND.search(body):
        parts.append('CMDSTR')
    if 'f' not in prefix and FORMAT_MARK.search(body):
        parts.append('FMTSTR')
    return '_'.join(parts) or 'STR'


def _tokens(code):
    try:
        yield from tokenize.generate_tokens(io.StringIO(code).readline)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return


def abstract_source(code):
    """Return a whitespace-separated abstract token stream; never raises."""
    out = []
    previous_type = tokenize.INDENT
    after_dot = False
    fstring_depth = 0
    for token in _tokens(code):
        kind, text = token.type, token.string
        if kind in (tokenize.COMMENT, tokenize.NL, tokenize.ENCODING, tokenize.ENDMARKER,
                    tokenize.INDENT, tokenize.DEDENT):
            continue
        if kind == tokenize.NEWLINE:
            out.append('NL')
            previous_type = kind
            after_dot = False
            continue
        if kind == tokenize.STRING:
            if previous_type in (tokenize.INDENT, tokenize.NEWLINE, tokenize.DEDENT):
                previous_type = kind  # docstring / bare string statement
                continue
            out.append(_string_category(text))
        elif getattr(tokenize, 'FSTRING_START', None) is not None and kind == tokenize.FSTRING_START:
            fstring_depth += 1
            out.append('FSTR')
        elif getattr(tokenize, 'FSTRING_MIDDLE', None) is not None and kind == tokenize.FSTRING_MIDDLE:
            if SQL.search(text):
                out.append('SQLSTR')
        elif getattr(tokenize, 'FSTRING_END', None) is not None and kind == tokenize.FSTRING_END:
            fstring_depth = max(0, fstring_depth - 1)
        elif kind == tokenize.NUMBER:
            out.append('NUM')
        elif kind == tokenize.NAME:
            if keyword.iskeyword(text) or text in SECURITY_VOCABULARY:
                out.append(text)
            elif not after_dot and text in BUILTINS:
                out.append(text)
            else:
                out.append('ID')
        else:
            out.append(text)
        after_dot = text == '.'
        previous_type = kind
    return ' '.join(out)


# ---- sink-shape features ----------------------------------------------------
import ast
import textwrap

SQL_SINKS = {'execute', 'executemany', 'executescript', 'raw', 'extra'}
EVAL_SINKS = {'eval', 'exec', 'compile', 'builtins.eval', 'builtins.exec'}
OS_SINKS = {'os.system', 'os.popen', 'os.execl', 'os.execv', 'os.execvp', 'os.spawnl', 'os.spawnv',
            'commands.getoutput', 'subprocess.getoutput', 'subprocess.getstatusoutput'}
SUBPROCESS = {'run', 'call', 'Popen', 'check_output', 'check_call'}
WEAK_RANDOM = {'random', 'randint', 'randrange', 'choice', 'choices', 'getrandbits', 'randbytes',
               'uniform', 'shuffle', 'sample', 'normalvariate'}
STRONG_RANDOM = {'token_hex', 'token_bytes', 'token_urlsafe', 'randbits', 'SystemRandom', 'urandom', 'uuid4'}
SOURCES = {'request', 'input', 'argv', 'environ', 'args', 'form', 'cookies', 'headers', 'params',
           'get_json', 'raw_input', 'stdin'}


def _parse(code):
    for candidate in (code, textwrap.dedent(code)):
        try:
            return ast.parse(candidate)
        except (SyntaxError, ValueError, RecursionError):
            continue
    return None


def _names(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


SANITIZING_CALLS = {'len', 'int', 'float', 'bool', 'abs', 'round'}


def _dirty(node, tainted):
    """True when a source or tainted name reaches the value of ``node``.

    Numeric casts/len and comprehensions that only emit constants (e.g.
    ``','.join('?' for _ in xs)`` placeholder lists) do not carry taint."""
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and isinstance(node.elt, ast.Constant):
        return False
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in SANITIZING_CALLS:
        return False
    if isinstance(node, ast.Name):
        return node.id in tainted or node.id in SOURCES
    if isinstance(node, ast.Attribute) and node.attr in SOURCES:
        return True
    return any(_dirty(child, tainted) for child in ast.iter_child_nodes(node))


def _shape(node):
    if isinstance(node, ast.JoinedStr):
        return 'FSTRING' if any(isinstance(v, ast.FormattedValue) for v in node.values) else 'CONST'
    if isinstance(node, ast.BinOp):
        return 'PERCENT' if isinstance(node.op, ast.Mod) else 'CONCAT'
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ('format', 'join'):
        return 'FORMAT'
    if isinstance(node, ast.Constant):
        return 'CONST'
    if isinstance(node, (ast.List, ast.Tuple)):
        return 'LIST'
    if isinstance(node, ast.Name):
        return 'NAME'
    return 'EXPR'


SHELL_WORDS = {'sh', 'bash', '/bin/sh', '/bin/bash', 'cmd', 'cmd.exe', 'powershell'}


def _owner(tree):
    owners = {}

    def visit(node, scope):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            scope = node
        owners[node] = scope
        for child in ast.iter_child_nodes(node):
            visit(child, scope)
    visit(tree, tree)
    return owners


def _scope_taint(scope, owners):
    """Flow-ordered may-taint (strong update only for unconditional statements) for the statements owned by one scope.

    Sources: request/input/argv-like names and the function's own parameters
    (snippets receive user data as arguments).  A method call that receives a
    tainted argument taints its receiver (``lst.append(x)``, ``conf.set(.., x)``),
    which covers container round-trips used by the OWASP flows.
    """
    tainted = set()
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        tainted = {a.arg for a in scope.args.args + scope.args.kwonlyargs if a.arg not in ('self', 'cls', 'app')}
    definitions = {}
    unconditional = {id(n) for n in getattr(scope, 'body', [])}
    events = []
    for node in ast.walk(scope):
        if owners.get(node) is not scope:
            continue
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and node.value is not None:
            events.append(node)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            events.append(node)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.With)):
            events.append(node)
    for node in sorted(events, key=lambda n: (n.lineno, n.col_offset)):
        if isinstance(node, ast.Call):
            values = list(node.args) + [k.value for k in node.keywords]
            if any(_dirty(v, tainted) for v in values):
                tainted.add(node.func.value.id)
            continue
        if isinstance(node, (ast.For, ast.AsyncFor)):
            if _dirty(node.iter, tainted):
                tainted |= _names(node.target)
            continue
        if isinstance(node, ast.With):
            for item in node.items:
                if item.optional_vars is not None and _dirty(item.context_expr, tainted):
                    tainted |= _names(item.optional_vars)
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        dirty = _dirty(node.value, tainted)
        for target in targets:
            for name in _names(target):
                if isinstance(node, ast.AugAssign) or not isinstance(target, ast.Name):
                    dirty = dirty or name in tainted  # subscript/attribute store keeps old taint
                if dirty:
                    tainted.add(name)
                elif id(node) in unconditional:
                    tainted.discard(name)  # strong update only outside branches/loops
                if isinstance(target, ast.Name):
                    definitions[name] = node.value
    return tainted, definitions


def _uses_shell_words(scope, owners):
    return any(isinstance(n, ast.Constant) and isinstance(n.value, str) and
               (n.value.strip() in SHELL_WORDS or n.value.strip() in ('-c', '/c'))
               for n in ast.walk(scope) if owners.get(n) is scope)


_REGEX_FALLBACK = [
    (re.compile(r'SystemRandom|\bsecrets\.|os\.urandom'), 'RAND_STRONG'),
    (re.compile(r'(?<![\w.])random\.(' + '|'.join(sorted(WEAK_RANDOM)) + r')\('), 'RAND_WEAK'),
    (re.compile(r'set_cookie\([^)]*secure\s*=\s*False', re.S), 'COOKIE_INSECURE'),
    (re.compile(r'set_cookie\([^)]*secure\s*=\s*True', re.S), 'COOKIE_SECURE'),
    (re.compile(r'\.execute(many|script)?\('), 'SINK_SQL'),
    (re.compile(r'(?<![\w.])(eval|exec)\('), 'SINK_EVAL'),
    (re.compile(r'os\.(system|popen)\(|shell\s*=\s*True'), 'SINK_SHELL'),
]


def _regex_tokens(code):
    """Coarse fallback when the running Python cannot parse the file (e.g. PEP 701 f-strings)."""
    return [token for pattern, token in _REGEX_FALLBACK if pattern.search(code)]


DYNAMIC_SHAPES = {'FSTRING', 'CONCAT', 'PERCENT', 'FORMAT'}


def _sink_features(kind, shape, flag):
    """Fine tokens plus sink-independent ones, so weights learned on one sink
    (e.g. SQL f-strings) transfer to combinations absent from training."""
    if kind == 'SHELL_ARGV':  # argv list that starts a shell: the string is shell-interpreted
        kind, group = 'SHELL', 'DYN'
    elif kind == 'ARGV':
        return ['SINK_ARGV', f'SINK_ARGV_{flag}', 'SAFE_API']
    else:
        group = 'DYN' if shape in DYNAMIC_SHAPES else 'STATIC' if shape in ('CONST', 'LIST') else 'OPAQUE'
    family = 'CMD' if kind in ('SHELL', 'OS') else 'SQL' if kind.startswith('SQL') else kind
    tokens = [f'SINK_{family}', f'SINK_{family}_{group}', f'SINK_{family}_{group}_{flag}',
              f'INJ_{group}', f'INJ_{group}_{flag}', f'INJ_{flag}']
    if kind == 'SQL_PARAM':
        tokens.append('SAFE_API' if group != 'DYN' else 'SQL_PARAM_DYN')
    return tokens


def sink_tokens(code):
    tree = _parse(code)
    if tree is None:
        return ['NOPARSE'] + _regex_tokens(code)
    owners = _owner(tree)
    cache = {}
    out = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        name = ast.unparse(call.func)
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else name
        arg = call.args[0] if call.args else None
        kind = None
        if attr in SQL_SINKS and arg is not None:
            kind = 'SQL_PARAM' if len(call.args) > 1 else 'SQL'
        elif name in EVAL_SINKS and arg is not None:
            kind = 'EVAL'
        elif name in OS_SINKS:
            kind = 'OS'
        elif attr in SUBPROCESS and ('subprocess' in name or attr == 'Popen'):
            shell = any(k.arg == 'shell' and not (isinstance(k.value, ast.Constant) and not k.value.value)
                        for k in call.keywords)
            kind = 'SHELL' if shell else ('SHELL_ARGV' if _uses_shell_words(owners[call], owners) else 'ARGV')
        elif 'SystemRandom' in name or attr in STRONG_RANDOM or name.startswith('secrets.'):
            out.append('RAND_STRONG')
        elif attr in WEAK_RANDOM and isinstance(call.func, ast.Attribute) and \
                isinstance(call.func.value, ast.Name) and call.func.value.id == 'random':
            out.append('RAND_WEAK')
        elif attr == 'set_cookie':
            secure = next((k.value for k in call.keywords if k.arg == 'secure'), None)
            out.append('COOKIE_SECURE' if isinstance(secure, ast.Constant) and secure.value
                       else 'COOKIE_INSECURE')
        if kind is None or arg is None:
            continue
        scope = owners[call]
        if scope not in cache:
            cache[scope] = _scope_taint(scope, owners)
        tainted, definitions = cache[scope]
        shape = _shape(arg)
        if shape == 'NAME' and arg.id in definitions:
            shape = _shape(definitions[arg.id])
        dirty = _dirty(arg, tainted)
        flag = 'TAINT' if dirty else 'CLEAN'
        out += _sink_features(kind, shape, flag)
    return out or ['NOSINK']


def abstract_with_sinks(code):
    return ' '.join(sink_tokens(code)) + ' SEP ' + abstract_source(code)
