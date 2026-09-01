import ast
import pathlib


def _required_params(node):
    args = node.args
    all_pos = list(args.posonlyargs) + list(args.args)
    n_defaults = len(args.defaults)
    n_required_pos = len(all_pos) - n_defaults
    required = []
    for idx, arg in enumerate(all_pos):
        if arg.arg in ("self", "cls"):
            continue
        if idx < n_required_pos:
            required.append((arg.arg, False))
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        if default is None:
            required.append((arg.arg, True))
    return required


def _missing_required_arg_calls(path):
    try:
        text = path.read_text(encoding="utf-8-sig")
        tree = ast.parse(text)
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return []
    module_funcs = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            module_funcs[node.name] = _required_params(node)
    problems = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        name = node.func.id
        if name not in module_funcs or not module_funcs[name]:
            continue
        required = module_funcs[name]
        pos_args = [a for a in node.args if not isinstance(a, ast.Starred)]
        has_star = any(isinstance(a, ast.Starred) for a in node.args)
        has_dstar = any(k.arg is None for k in node.keywords)
        kw_names = {k.arg for k in node.keywords if k.arg is not None}
        non_kw_required = [n for (n, is_kw) in required if not is_kw]
        missing = []
        for pname, is_kwonly in required:
            if is_kwonly:
                bound = pname in kw_names or has_dstar
            else:
                if pname in kw_names or has_dstar or has_star:
                    bound = True
                else:
                    idx = non_kw_required.index(pname) if pname in non_kw_required else -1
                    bound = idx >= 0 and idx < len(pos_args)
            if not bound:
                missing.append(pname)
        if missing:
            problems.append((node.lineno, name, missing))
    return problems


def test_no_module_function_called_without_required_arguments():
    services = pathlib.Path("services")
    failures = []
    for py in sorted(services.rglob("*.py")):
        for lineno, func, missing in _missing_required_arg_calls(py):
            failures.append(f"{py}:{lineno}: {func} missing required arg(s) {missing}")
    assert not failures, "\n".join(failures)
