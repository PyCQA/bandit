#
# SPDX-License-Identifier: Apache-2.0
#
r"""
========================================
B202: Test for unsafe tarfile extraction
========================================

This plugin will look for usage of ``tarfile.extractall()`` and
``tarfile.extract()`` without safe member validation or filtering.

Severity are set as follows:

* ``tarfile.extractall(members=function(tarfile))`` - LOW
* ``tarfile.extractall(members=?)`` - member is not a function - MEDIUM
* ``tarfile.extractall()`` - members from the archive is trusted - HIGH
* ``tarfile.extract()`` - member from the archive is trusted - HIGH
* ``filter='data'`` passed to ``extractall()`` or ``extract()`` - No issue

Use ``filter='data'`` (Python 3.12+) or ``tarfile.extractall(members=...)``
with a function that inspects each member. Discard files that contain
directory traversal sequences such as ``../`` or ``\..`` along with all
special filetypes unless you explicitly need them.

:Example:

.. code-block:: none

    >> Issue: [B202:tarfile_unsafe_members] Unsafe tarfile extraction used
    without any validation. Please check and discard dangerous members.
    Severity: High   Confidence: High
    CWE: CWE-22 (https://cwe.mitre.org/data/definitions/22.html)
    Location: examples/tarfile_extractall.py:8
    More Info:
    https://bandit.readthedocs.io/en/latest/plugins/b202_tarfile_unsafe_members.html
    7	    tar = tarfile.open(filename)
    8	    tar.extractall(path=tempfile.mkdtemp())
    9	    tar.close()


.. seealso::

 - https://docs.python.org/3/library/tarfile.html#tarfile.TarFile.extractall
 - https://docs.python.org/3/library/tarfile.html#tarfile.TarFile.extract
 - https://docs.python.org/3/library/tarfile.html#tarfile.TarInfo

.. versionadded:: 1.7.5

.. versionchanged:: 1.7.8
    Added check for filter parameter

"""
import ast

import bandit
from bandit.core import issue
from bandit.core import test_properties as test
from bandit.core import utils

TARFILE_OPENERS = (
    "tarfile.open",
    "tarfile.TarFile",
    "tarfile.TarFile.open",
    "tarfile.TarFile.taropen",
    "tarfile.TarFile.gzopen",
    "tarfile.TarFile.bz2open",
    "tarfile.TarFile.xzopen",
)


def exec_issue(level, members=""):
    if level == bandit.LOW:
        return bandit.Issue(
            severity=bandit.LOW,
            confidence=bandit.LOW,
            cwe=issue.Cwe.PATH_TRAVERSAL,
            text="Usage of tarfile.extractall(members=function(tarfile)). "
            "Make sure your function properly discards dangerous members "
            "{members}).".format(members=members),
        )
    elif level == bandit.MEDIUM:
        return bandit.Issue(
            severity=bandit.MEDIUM,
            confidence=bandit.MEDIUM,
            cwe=issue.Cwe.PATH_TRAVERSAL,
            text="Found tarfile.extractall(members=?) but couldn't "
            "identify the type of members. "
            "Check if the members were properly validated "
            "{members}).".format(members=members),
        )
    else:
        return bandit.Issue(
            severity=bandit.HIGH,
            confidence=bandit.HIGH,
            cwe=issue.Cwe.PATH_TRAVERSAL,
            text="Unsafe tarfile extraction used without any validation. "
            "Please check and discard dangerous members.",
        )


def get_members_value(context):
    for keyword in context.node.keywords:
        if keyword.arg == "members":
            arg = keyword.value
            if isinstance(arg, ast.Call):
                func_id = (
                    arg.func.attr
                    if isinstance(arg.func, ast.Attribute)
                    else getattr(arg.func, "id", "")
                )
                return {"Function": func_id}
            else:
                value = arg.id if isinstance(arg, ast.Name) else arg
                return {"Other": value}


def is_filter_data(context):
    for keyword in context.node.keywords:
        if keyword.arg == "filter":
            arg = keyword.value
            return isinstance(arg, ast.Constant) and arg.value == "data"


def is_tarfile_imported(context):
    if context.is_module_imported_exact("tarfile"):
        return True
    imports = context._context.get("imports") or ()
    return any(
        isinstance(imp, str) and imp.startswith("tarfile.") for imp in imports
    )


def _resolve_qualname(node, aliases):
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        prefix = _resolve_qualname(node.value, aliases)
        if prefix:
            qual = f"{prefix}.{node.attr}"
            return aliases.get(qual, qual)
    return ""


def _is_tarfile_annotation(annotation, aliases):
    if annotation is None:
        return False
    for sub in ast.walk(annotation):
        if _resolve_qualname(sub, aliases) == "tarfile.TarFile":
            return True
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            try:
                parsed = ast.parse(sub.value, mode="eval")
            except SyntaxError:
                continue
            if _is_tarfile_annotation(parsed.body, aliases):
                return True
    return False


def _is_tarfile_expr(expr, aliases):
    if not isinstance(expr, ast.Call):
        return False
    call_name = utils.get_call_name(expr, aliases)
    if call_name in TARFILE_OPENERS:
        return True
    if call_name in ("closing", "contextlib.closing") and expr.args:
        return _is_tarfile_expr(expr.args[0], aliases)
    return False


def _target_key(node):
    if isinstance(node, ast.Name):
        return node.id
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    ):
        return f"self.{node.attr}"
    return None


def _contains_node(root, target):
    if root is None or target is None:
        return False
    if root is target:
        return True
    if getattr(target, "_bandit_parent", None) is not None:
        cur = target._bandit_parent
        while cur is not None:
            if cur is root:
                return True
            cur = getattr(cur, "_bandit_parent", None)
        return False
    return any(node is target for node in ast.walk(root))


def _classify_expr(expr, env, aliases):
    if _is_tarfile_expr(expr, aliases):
        return "tarfile"
    key = _target_key(expr)
    if key and key in env:
        return env[key]
    return "other"


def _bind_target(target, value, env, aliases):
    key = _target_key(target)
    if key is not None:
        env[key] = (
            _classify_expr(value, env, aliases)
            if value is not None
            else "other"
        )
    elif isinstance(target, (ast.Tuple, ast.List)):
        if isinstance(value, (ast.Tuple, ast.List)) and len(
            target.elts
        ) == len(value.elts):
            for tgt_elt, val_elt in zip(target.elts, value.elts):
                _bind_target(tgt_elt, val_elt, env, aliases)
        else:
            for tgt_elt in target.elts:
                _bind_target(tgt_elt, None, env, aliases)


def _scan_named_exprs(node, env, stop_at, aliases):
    if node is None or node is stop_at:
        return
    for child in ast.iter_child_nodes(node):
        if child is stop_at:
            return
        if isinstance(
            child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            continue
        if isinstance(child, ast.NamedExpr) and not _contains_node(
            child.value, stop_at
        ):
            _bind_target(child.target, child.value, env, aliases)
        _scan_named_exprs(child, env, stop_at, aliases)
        if _contains_node(child, stop_at):
            return


def _merge_branch_envs(base_env, branch_envs):
    keys = set(base_env)
    for b_env in branch_envs:
        keys.update(b_env)
    for key in keys:
        statuses = [b_env[key] for b_env in branch_envs if key in b_env]
        if "tarfile" in statuses:
            base_env[key] = "tarfile"
        elif statuses:
            base_env[key] = statuses[-1]


def _scan_containing_try(stmt, env, stop_at, aliases):
    if any(_contains_node(sub, stop_at) for sub in stmt.body):
        _scan_stmts(stmt.body, env, stop_at, aliases)
        return
    _scan_stmts(stmt.body, env, None, aliases)
    for handler in stmt.handlers:
        if _contains_node(handler, stop_at):
            if isinstance(handler.name, str):
                env[handler.name] = "other"
            _scan_stmts(handler.body, env, stop_at, aliases)
            return
    if any(_contains_node(sub, stop_at) for sub in stmt.orelse):
        _scan_stmts(stmt.orelse, env, stop_at, aliases)
        return
    branch_envs = [env.copy()]
    for handler in stmt.handlers:
        env_h = env.copy()
        if isinstance(handler.name, str):
            env_h[handler.name] = "other"
        _scan_stmts(handler.body, env_h, None, aliases)
        branch_envs.append(env_h)
    _merge_branch_envs(env, branch_envs)
    _scan_stmts(stmt.orelse, env, None, aliases)
    _scan_stmts(stmt.finalbody, env, stop_at, aliases)


def _scan_containing_stmt(stmt, env, stop_at, aliases):
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        for item in stmt.items:
            _scan_named_exprs(item.context_expr, env, stop_at, aliases)
            if _contains_node(item.context_expr, stop_at) or _contains_node(
                item.optional_vars, stop_at
            ):
                return
            if item.optional_vars is not None:
                _bind_target(
                    item.optional_vars, item.context_expr, env, aliases
                )
        _scan_stmts(stmt.body, env, stop_at, aliases)
    elif isinstance(stmt, (ast.If, ast.While)):
        _scan_named_exprs(stmt.test, env, stop_at, aliases)
        if not _contains_node(stmt.test, stop_at):
            target_stmts = (
                stmt.body
                if any(_contains_node(sub, stop_at) for sub in stmt.body)
                else stmt.orelse
            )
            _scan_stmts(target_stmts, env, stop_at, aliases)
    elif isinstance(stmt, (ast.For, ast.AsyncFor)):
        _scan_named_exprs(stmt.iter, env, stop_at, aliases)
        if not (
            _contains_node(stmt.iter, stop_at)
            or _contains_node(stmt.target, stop_at)
        ):
            if any(_contains_node(sub, stop_at) for sub in stmt.body):
                _bind_target(stmt.target, None, env, aliases)
                _scan_stmts(stmt.body, env, stop_at, aliases)
            else:
                _scan_stmts(stmt.orelse, env, stop_at, aliases)
    elif hasattr(stmt, "handlers") and isinstance(stmt.handlers, list):
        _scan_containing_try(stmt, env, stop_at, aliases)
    elif hasattr(stmt, "cases") and isinstance(stmt.cases, list):
        _scan_named_exprs(stmt.subject, env, stop_at, aliases)
        for case in stmt.cases:
            if _contains_node(case, stop_at):
                _scan_stmts(case.body, env, stop_at, aliases)
                break
    else:
        _scan_named_exprs(stmt, env, stop_at, aliases)


def _scan_stmts(stmts, env, stop_at, aliases):
    for stmt in stmts:
        if stmt is stop_at:
            return
        if isinstance(
            stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            continue
        if stop_at is not None and _contains_node(stmt, stop_at):
            _scan_containing_stmt(stmt, env, stop_at, aliases)
            return
        if isinstance(stmt, ast.Assign):
            _scan_named_exprs(stmt.value, env, None, aliases)
            for target in stmt.targets:
                _bind_target(target, stmt.value, env, aliases)
        elif isinstance(stmt, ast.AnnAssign):
            _scan_named_exprs(stmt.value, env, None, aliases)
            key = _target_key(stmt.target)
            if key is not None:
                if stmt.value is not None:
                    if (
                        isinstance(stmt.value, ast.Constant)
                        and stmt.value.value is None
                        and _is_tarfile_annotation(stmt.annotation, aliases)
                    ):
                        env[key] = "tarfile"
                    else:
                        env[key] = _classify_expr(stmt.value, env, aliases)
                elif _is_tarfile_annotation(stmt.annotation, aliases):
                    env[key] = "tarfile"
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                _scan_named_exprs(item.context_expr, env, None, aliases)
                if item.optional_vars is not None:
                    _bind_target(
                        item.optional_vars, item.context_expr, env, aliases
                    )
            _scan_stmts(stmt.body, env, None, aliases)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            _scan_named_exprs(stmt.iter, env, None, aliases)
            _bind_target(stmt.target, None, env, aliases)
            _scan_stmts(stmt.body, env, None, aliases)
            _scan_stmts(stmt.orelse, env, None, aliases)
        elif isinstance(stmt, ast.While):
            _scan_named_exprs(stmt.test, env, None, aliases)
            _scan_stmts(stmt.body, env, None, aliases)
            _scan_stmts(stmt.orelse, env, None, aliases)
        elif isinstance(stmt, ast.If):
            _scan_named_exprs(stmt.test, env, None, aliases)
            env_body = env.copy()
            _scan_stmts(stmt.body, env_body, None, aliases)
            env_else = env.copy()
            _scan_stmts(stmt.orelse, env_else, None, aliases)
            _merge_branch_envs(env, [env_body, env_else])
        elif hasattr(stmt, "handlers") and isinstance(stmt.handlers, list):
            env_try = env.copy()
            _scan_stmts(stmt.body, env_try, None, aliases)
            _scan_stmts(stmt.orelse, env_try, None, aliases)
            branch_envs = [env_try]
            for handler in stmt.handlers:
                env_h = env_try.copy()
                if isinstance(handler.name, str):
                    env_h[handler.name] = "other"
                _scan_stmts(handler.body, env_h, None, aliases)
                branch_envs.append(env_h)
            _merge_branch_envs(env, branch_envs)
            _scan_stmts(stmt.finalbody, env, None, aliases)
        elif hasattr(stmt, "cases") and isinstance(stmt.cases, list):
            _scan_named_exprs(stmt.subject, env, None, aliases)
            branch_envs = []
            for case in stmt.cases:
                env_c = env.copy()
                _scan_stmts(case.body, env_c, None, aliases)
                branch_envs.append(env_c)
            if branch_envs:
                _merge_branch_envs(env, branch_envs)
        else:
            _scan_named_exprs(stmt, env, None, aliases)


def _bind_function_args(func_node, env, aliases):
    args = func_node.args
    all_args = (
        list(getattr(args, "posonlyargs", ()))
        + list(args.args)
        + list(args.kwonlyargs)
    )
    if args.vararg is not None:
        all_args.append(args.vararg)
    if args.kwarg is not None:
        all_args.append(args.kwarg)
    for arg in all_args:
        if _is_tarfile_annotation(arg.annotation, aliases):
            env[arg.arg] = "tarfile"
        else:
            env[arg.arg] = "unknown"


def _collect_class_self_attrs(class_node, skip_method, env, aliases):
    branch_envs = []
    for item in class_node.body:
        if item is skip_method:
            continue
        if isinstance(item, ast.AnnAssign) and isinstance(
            item.target, ast.Name
        ):
            self_key = f"self.{item.target.id}"
            if _is_tarfile_annotation(item.annotation, aliases) or (
                item.value is not None
                and _is_tarfile_expr(item.value, aliases)
            ):
                env[self_key] = "tarfile"
        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            method_env = {}
            _bind_function_args(item, method_env, aliases)
            _scan_stmts(item.body, method_env, None, aliases)
            self_only = {
                k: v for k, v in method_env.items() if k.startswith("self.")
            }
            if self_only:
                branch_envs.append(self_only)
    if branch_envs:
        self_merged = {k: v for k, v in env.items() if k.startswith("self.")}
        _merge_branch_envs(self_merged, branch_envs)
        env.update(self_merged)


def _resolve_receiver_status(receiver, call_node, aliases):
    key = _target_key(receiver)
    if key is None:
        return "unknown"

    spine = []
    cur = getattr(call_node, "_bandit_parent", None)
    while cur is not None:
        if isinstance(
            cur,
            (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
        ):
            spine.append(cur)
        cur = getattr(cur, "_bandit_parent", None)
    spine.reverse()
    spine.append(call_node)

    env = {}
    for idx, node in enumerate(spine[:-1]):
        next_node = spine[idx + 1]
        if isinstance(node, ast.Module):
            _scan_stmts(node.body, env, next_node, aliases)
        elif isinstance(node, ast.ClassDef):
            if isinstance(next_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _collect_class_self_attrs(node, next_node, env, aliases)
            else:
                _scan_stmts(node.body, env, next_node, aliases)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _bind_function_args(node, env, aliases)
            _scan_stmts(node.body, env, next_node, aliases)

    return env.get(key, "unknown")


def is_tarfile_extract_call(context):
    call_name = context.call_function_name
    if call_name not in ("extract", "extractall"):
        return False

    qualname = context.call_function_name_qual or ""
    if qualname in (f"tarfile.{call_name}", f"tarfile.TarFile.{call_name}"):
        return True

    call_node = context.node
    if not isinstance(call_node, ast.AST):
        return call_name == "extractall"
    if isinstance(call_node, ast.Call) and isinstance(
        call_node.func, ast.Attribute
    ):
        receiver = call_node.func.value
        aliases = context.import_aliases or {}
        if isinstance(receiver, ast.Call):
            return _is_tarfile_expr(receiver, aliases)
        if not (isinstance(receiver, ast.Name) and receiver.id in aliases):
            status = _resolve_receiver_status(receiver, call_node, aliases)
            return (
                status == "tarfile"
                if call_name == "extract"
                else status != "other"
            )
    return False


@test.test_id("B202")
@test.checks("Call")
def tarfile_unsafe_members(context):
    if is_tarfile_imported(context) and is_tarfile_extract_call(context):
        call_keywords = context.call_keywords or {}
        if "filter" in call_keywords and is_filter_data(context):
            return None
        if (
            context.call_function_name == "extractall"
            and "members" in call_keywords
        ):
            members = get_members_value(context)
            if "Function" in members:
                return exec_issue(bandit.LOW, members)
            else:
                return exec_issue(bandit.MEDIUM, members)
        return exec_issue(bandit.HIGH)
