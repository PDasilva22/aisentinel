# This file is part of AISentinel.
#
# AISentinel is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# AISentinel is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with AISentinel. If not, see <https://www.gnu.org/licenses/>.
#

"""Follow untrusted text through a Python function.

Three kinds of text are followed: what a model answers ("llm"), what a model
passes to a tool ("tool") and what a web or console user sends ("user"). A value
keeps its kind through assignments, attributes, f-strings and string methods, and
loses it when it goes through any other function, which may be a sanitizer. What a
function of the same file returns is followed; what it receives is not.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

LLM, TOOL, USER = "llm", "tool", "user"
Kinds = frozenset[str]
NONE: Kinds = frozenset()

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

_LLM_CALLS = (
    "completions.create",
    "completions.parse",
    "responses.create",
    "responses.parse",
    "messages.create",
    "ChatCompletion.create",
    "ChatCompletion.acreate",
    "Completion.create",
    "generate_content",
    "generate_content_async",
    "chat.complete",
    "chat.complete_async",
    "litellm.completion",
    "litellm.acompletion",
    "ollama.chat",
    "ollama.generate",
    "text_generation",
)
# These names are common, so the receiver must also look like a model
_LLM_METHODS = {"invoke", "ainvoke", "predict", "apredict", "send_message", "run"}
_LLM_RECEIVERS = ("llm", "chain", "model", "chat", "agent")

# Model servers called over plain HTTP
_LLM_ENDPOINT = re.compile(
    r"/api/(?:generate|chat)\b|/chat/completions\b|/v1/(?:messages|responses)\b"
    r"|:generateContent\b"
)
_HTTP_POST = ("requests.post", "httpx.post", "client.post", "session.post")

_TOOL_DECORATORS = {
    "tool",
    "async_tool",
    "function_tool",
    "kernel_function",
    "ai_tool",
    "ai_function",
    "ai_fn",
}
# Calls that turn a plain function into a tool, and usual names for its input
_TOOL_WRAPPERS = {"Tool", "StructuredTool", "FunctionTool", "from_function"}
_TOOL_WRAPPERS |= {"from_defaults", "register_function", "add_tool"}
_TOOL_INPUTS = {"tool_input", "tool_args", "tool_arguments"}
_ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "websocket", "api_route"}
_REQUEST_NAMES = {"request", "req"}
_REQUEST_DATA = {
    "json",
    "get_json",
    "form",
    "args",
    "values",
    "data",
    "body",
    "query_params",
    "GET",
    "POST",
}
_CONSOLE_INPUT = {"input", "sys.argv"}

# Functions that return their argument in another form
_PASS_THROUGH = {
    "str",
    "repr",
    "list",
    "dict",
    "tuple",
    "sorted",
    "reversed",
    "next",
    "text",
    "sqlalchemy.text",
    "json.loads",
    "json.dumps",
    "textwrap.dedent",
    "re.findall",
    "re.search",
    "re.match",
    "re.sub",
}
# Methods of a value whose result no longer carries its text
_NEUTRAL_METHODS = {
    "isdigit",
    "isalpha",
    "isalnum",
    "startswith",
    "endswith",
    "count",
    "find",
    "index",
    "encode_html",
}

_CODE_SINKS = {"eval", "exec", "builtins.eval", "builtins.exec"}
_CODE_METHODS = {"runsource", "runcode"}  # code.InteractiveInterpreter
_SHELL_SINKS = {
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
}
_PROCESS_SINKS = {
    f"subprocess.{name}"
    for name in ("run", "call", "check_call", "check_output", "Popen")
}
_HTML_SINKS = {"Markup", "mark_safe", "render_template_string", "HTMLResponse"}
_SQL_METHODS = {"execute", "executescript", "exec_driver_sql", "read_sql"}
_SQL_RECEIVER = re.compile(r"cur|conn|db|database|session|engine|sql|^pd$|pandas", re.I)
_SYSTEM_KEYWORDS = {"system", "system_instruction", "instructions", "system_prompt"}
# Said of any object: an agent or a model configured with these
_SYSTEM_SETTINGS = {"system_instruction", "system_prompt", "system_message"}
_SYSTEM_ROLES = {"system", "developer"}

_NO_APPROVAL = {
    ("auto_approve", True),
    ("human_in_the_loop", False),
    ("require_approval", False),
    ("require_approval", "never"),
    ("needs_approval", False),
}
_COMMAND_TOOLS = {
    "ShellTool",
    "BashProcess",
    "TerminalTool",
    "PythonREPL",
    "PythonREPLTool",
    "PythonAstREPLTool",
}


@dataclass(frozen=True)
class Flow:
    """A problem found in the syntax tree."""

    rule_id: str
    severity: str
    message: str
    line: int


@dataclass
class _Scope:
    names: dict[str, Kinds] = field(default_factory=dict)

    def copy(self) -> _Scope:
        return _Scope(dict(self.names))

    def merge(self, other: _Scope) -> None:
        for name, kinds in other.names.items():
            self.names[name] = self.names.get(name, NONE) | kinds


def dotted_name(node: ast.expr) -> str:
    """`a.b.c` for an attribute chain. Calls inside it are skipped: `A().b` is `A.b`."""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            break
        else:
            break
    return ".".join(reversed(parts))


def string_constants(tree: ast.Module) -> dict[str, str]:
    """Names that hold a literal string: `MODEL = "owner/name"`."""
    return {
        target.id: node.value.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        for target in node.targets
        if isinstance(target, ast.Name)
    }


def calls_model_server(content: str) -> bool:
    return _LLM_ENDPOINT.search(content) is not None


def is_llm_call(call: ast.Call) -> bool:
    name = dotted_name(call.func)
    if any(name == known or name.endswith("." + known) for known in _LLM_CALLS):
        return True
    receiver, _, method = name.rpartition(".")
    return method in _LLM_METHODS and any(
        word in receiver.lower() for word in _LLM_RECEIVERS
    )


def find_flows(tree: ast.Module) -> list[Flow]:
    """Every dangerous flow and agent setting in a module that uses an LLM."""
    analysis = _Analysis(tree)
    # Repeated because a function may return what another one returns.
    for _ in range(3):
        before = dict(analysis.returns)
        analysis.run_module()
        if analysis.returns == before:
            break
    analysis.flows.update(_agent_settings(tree))
    analysis.flows.update(_endless_loops(tree))
    return sorted(analysis.flows, key=lambda f: (f.line, f.rule_id))


def _functions(tree: ast.AST, prefix: str = "") -> Iterator[tuple[str, FunctionNode]]:
    """Every function with the name its callers use, `self.x` for a method."""
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, FunctionNode):
            yield prefix + node.name, node
            yield from _functions(node)
        elif isinstance(node, ast.ClassDef):
            yield from _functions(node, "self.")
        else:
            yield from _functions(node, prefix)


def _tool_functions(tree: ast.Module) -> tuple[set[str], list[ast.Lambda]]:
    """Functions handed to an agent as tools without a decorator."""
    candidates: list[ast.expr | None] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if dotted_name(node.func).rpartition(".")[2] in _TOOL_WRAPPERS:
                candidates += [*node.args, *(k.value for k in node.keywords)]
            for keyword in node.keywords:
                if keyword.arg == "tools" and isinstance(keyword.value, ast.List):
                    candidates += keyword.value.elts
        elif isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and "tool" in t.id.lower() for t in node.targets
        ):
            if isinstance(node.value, ast.List):
                candidates += node.value.elts
            elif isinstance(node.value, ast.Dict):
                candidates += node.value.values
    names = {
        dotted_name(c) for c in candidates if isinstance(c, ast.Name | ast.Attribute)
    }
    return names, [c for c in candidates if isinstance(c, ast.Lambda)]


def _decorators(function: FunctionNode) -> set[str]:
    return {dotted_name(d).rpartition(".")[2] for d in function.decorator_list}


def _parameters(function: FunctionNode, is_tool: bool) -> dict[str, Kinds]:
    """Kind of each parameter, clearing any module variable of the same name."""
    arguments = function.args
    parameters = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
    decorators = _decorators(function)
    kinds = NONE
    if is_tool or decorators & _TOOL_DECORATORS:
        kinds = frozenset({TOOL})
    elif decorators & _ROUTE_DECORATORS:
        kinds = frozenset({USER})

    result: dict[str, Kinds] = {}
    defaults = [None] * (
        len(parameters) - len(arguments.kwonlyargs) - len(arguments.defaults)
    )
    defaults += [*arguments.defaults, *arguments.kw_defaults]
    for parameter, default in zip(parameters, defaults, strict=True):
        annotation = dotted_name(parameter.annotation) if parameter.annotation else ""
        injected = (
            parameter.arg in {"self", "cls", "ctx", "context", "db", "session"}
            or parameter.arg in _REQUEST_NAMES
            and annotation.rpartition(".")[2] in {"", "Request", "HttpRequest"}
            or annotation in {"int", "float", "bool"}
            or annotation.endswith("Request")
            and annotation in {"Request", "fastapi.Request"}
            or isinstance(default, ast.Call)
            and dotted_name(default.func).endswith("Depends")
        )
        if parameter.arg in _TOOL_INPUTS:
            result[parameter.arg] = frozenset({TOOL})
        else:
            result[parameter.arg] = NONE if injected else kinds
    return result


class _Analysis:
    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.flows: set[Flow] = set()
        self.functions = list(_functions(tree))
        self.tools, self.tool_lambdas = _tool_functions(tree)
        self.strings = string_constants(tree)
        self.system_fields = _system_placeholders(tree)
        self.uses_flask = any(
            isinstance(node, ast.ImportFrom) and node.module == "flask"
            for node in ast.walk(tree)
        )
        # What each function of the module returns
        self.returns: dict[str, Kinds] = {}
        self.returned: Kinds = NONE
        self.in_html_route = False
        self.loop_depth = 0

    def run_module(self) -> None:
        module = _Scope()
        self.in_html_route = False
        self.run_block(self.tree.body, module)
        # A function sees the final value of the module's variables.
        for name, function in self.functions:
            scope = module.copy()
            scope.names.update(_parameters(function, name in self.tools))
            self.returned = NONE
            self.in_html_route = self.uses_flask and bool(
                _decorators(function) & _ROUTE_DECORATORS
            )
            self.run_block(function.body, scope)
            # A tool's own argument says nothing about its other callers.
            known = self.returns.get(name, NONE)
            self.returns[name] = known | (self.returned - {TOOL})
        for function in self.tool_lambdas:
            scope = module.copy()
            for parameter in function.args.args:
                scope.names[parameter.arg] = frozenset({TOOL})
            self.check(function.body, scope)

    # ── Statements, in the order they run ──

    def run_block(self, body: list[ast.stmt], scope: _Scope) -> None:
        for statement in body:
            self.run(statement, scope)

    def run(self, node: ast.stmt, scope: _Scope) -> None:
        if isinstance(node, FunctionNode):
            return  # analysed on its own
        if isinstance(node, ast.ClassDef):
            self.run_block(node.body, scope.copy())
        elif isinstance(node, ast.If):
            self.check(node.test, scope)
            other = scope.copy()
            self.run_block(node.body, scope)
            self.run_block(node.orelse, other)
            scope.merge(other)
        elif isinstance(node, ast.For | ast.AsyncFor | ast.While):
            if isinstance(node, ast.While):
                self.check(node.test, scope)
            else:
                self.check(node.iter, scope)
                self.assign(node.target, self.kinds(node.iter, scope), scope)
            before = scope.copy()
            # Twice, so that a value set at the end reaches the start. Only once
            # when deeply nested, since each level doubles the work.
            self.loop_depth += 1
            for _ in range(2 if self.loop_depth <= 3 else 1):
                self.run_block(node.body, scope)
            self.loop_depth -= 1
            scope.merge(before)
            self.run_block(node.orelse, scope)
        elif isinstance(node, ast.Try | ast.TryStar):
            self.run_block(node.body, scope)
            for handler in node.handlers:
                branch = scope.copy()
                self.run_block(handler.body, branch)
                scope.merge(branch)
            self.run_block(node.orelse, scope)
            self.run_block(node.finalbody, scope)
        elif isinstance(node, ast.With | ast.AsyncWith):
            for item in node.items:
                self.check(item.context_expr, scope)
                if item.optional_vars:
                    kinds = self.kinds(item.context_expr, scope)
                    self.assign(item.optional_vars, kinds, scope)
            self.run_block(node.body, scope)
        elif isinstance(node, ast.Match):
            self.check(node.subject, scope)
            for case in node.cases:
                branch = scope.copy()
                self.run_block(case.body, branch)
                scope.merge(branch)
        else:
            self.check(node, scope)
            if isinstance(node, ast.Return) and node.value:
                kinds = self.kinds(node.value, scope)
                self.returned |= kinds
                if self.in_html_route and LLM in kinds and _builds_html(node.value):
                    message = "Model output is shown as HTML without escaping"
                    self.report("AISEC-005", "high", message, node.value)
            elif isinstance(node, ast.Assign):
                kinds = self.kinds(node.value, scope)
                for target in node.targets:
                    self.assign(target, kinds, scope)
            elif isinstance(node, ast.AnnAssign) and node.value:
                self.assign(node.target, self.kinds(node.value, scope), scope)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                name = node.target.id
                kinds = scope.names.get(name, NONE) | self.kinds(node.value, scope)
                scope.names[name] = kinds

    def assign(self, target: ast.expr, kinds: Kinds, scope: _Scope) -> None:
        if isinstance(target, ast.Name):
            scope.names[target.id] = kinds
        elif isinstance(target, ast.Tuple | ast.List):
            for element in target.elts:
                self.assign(element, kinds, scope)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, kinds, scope)
        elif isinstance(target, ast.Attribute):
            scope.names[ast.unparse(target)] = kinds

    # ── Expressions ──

    def kinds(self, node: ast.expr | None, scope: _Scope) -> Kinds:
        """Kinds of untrusted text that an expression may contain."""
        if node is None or isinstance(node, ast.Constant | ast.Lambda | ast.Compare):
            return NONE
        if isinstance(node, ast.Name):
            return scope.names.get(node.id, NONE)
        if isinstance(node, ast.Attribute):
            if ast.unparse(node) in scope.names:
                return scope.names[ast.unparse(node)]
            if _is_request_data(node) or dotted_name(node) in _CONSOLE_INPUT:
                return frozenset({USER})
            return self.kinds(node.value, scope)
        if isinstance(node, ast.Subscript):
            return self.kinds(node.value, scope)
        if isinstance(node, ast.Call):
            return self.call_kinds(node, scope)
        if isinstance(node, ast.IfExp):
            return self.kinds(node.body, scope) | self.kinds(node.orelse, scope)
        if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp):
            inner = scope.copy()
            for generator in node.generators:
                self.assign(generator.target, self.kinds(generator.iter, inner), inner)
            return self.kinds(node.elt, inner)
        result = NONE
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                result |= self.kinds(child, scope)
        return result

    def call_kinds(self, call: ast.Call, scope: _Scope) -> Kinds:
        if is_llm_call(call):
            return frozenset({LLM})
        name = dotted_name(call.func)
        if name in _CONSOLE_INPUT or _is_request_data(call.func):
            return frozenset({USER})
        if name in self.returns:
            return self.returns[name]
        if name.endswith(_HTTP_POST) and call.args:
            url = call.args[0]
            text = self.strings.get(url.id) if isinstance(url, ast.Name) else None
            if calls_model_server(text or ast.unparse(url)):
                return frozenset({LLM})
        arguments = NONE
        for argument in [*call.args, *(k.value for k in call.keywords)]:
            arguments |= self.kinds(argument, scope)
        if name in _PASS_THROUGH:
            return arguments
        if isinstance(call.func, ast.Attribute):
            if call.func.attr in _NEUTRAL_METHODS:
                return NONE
            receiver = self.kinds(call.func.value, scope)
            if call.func.attr in {"format", "join", "format_map", "replace"}:
                return receiver | arguments
            return receiver
        return NONE

    # ── Sinks ──

    def check(self, node: ast.AST, scope: _Scope) -> None:
        for child in _walk_scope(node):
            if isinstance(child, ast.Call):
                self.check_call(child, scope)
            elif isinstance(child, ast.Dict):
                self.check_message(child, scope)
            elif isinstance(child, ast.Yield) and child.value:
                self.returned |= self.kinds(child.value, scope)

    def report(self, rule: str, severity: str, message: str, node: ast.expr) -> None:
        self.flows.add(Flow(rule, severity, message, node.lineno))

    def check_call(self, call: ast.Call, scope: _Scope) -> None:
        name = dotted_name(call.func)
        last = name.rpartition(".")[2]
        first = call.args[0] if call.args else None

        for keyword in call.keywords:
            if keyword.arg in _SYSTEM_SETTINGS or (
                keyword.arg == "instructions" and last.endswith("Agent")
            ):
                self.check_system(keyword.value, scope)

        if is_llm_call(call) or last == "SystemMessage":
            keywords = _SYSTEM_KEYWORDS
            if last == "SystemMessage":
                keywords = {"content"}
                self.check_system(first, scope)
            for keyword in call.keywords:
                if keyword.arg in keywords:
                    self.check_system(keyword.value, scope)
            if isinstance(first, ast.Dict):  # values for a prompt template
                for key, value in zip(first.keys, first.values, strict=True):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value in self.system_fields
                    ):
                        self.check_system(value, scope)
            return

        kinds = self.kinds(first, scope)
        if not kinds & {LLM, TOOL}:
            return
        # A tool's argument is also written by the model, which is what
        # "excessive agency" is about.
        rule = "AISEC-006" if TOOL in kinds else "AISEC-005"
        source = "Tool argument" if TOOL in kinds else "Model output"
        if name in _CODE_SINKS or last in _CODE_METHODS:
            self.report(rule, "critical", f"{source} is run as Python code", call)
        elif name in _SHELL_SINKS or (
            name in _PROCESS_SINKS and self.reaches_shell(call, scope)
        ):
            self.report(rule, "critical", f"{source} is run as a command", call)
        elif last in _SQL_METHODS and _SQL_RECEIVER.search(name.rpartition(".")[0]):
            self.report(rule, "high", f"{source} is run as SQL", call)
        elif LLM in kinds and (
            last in _HTML_SINKS
            or _allows_html(call)
            or (last in {"Response", "make_response"} and first and _builds_html(first))
        ):
            message = "Model output is shown as HTML without escaping"
            self.report("AISEC-005", "high", message, call)

    def reaches_shell(self, call: ast.Call, scope: _Scope) -> bool:
        """`["git", text]` is safe; `text`, `[text]` and shell=True are not."""
        for keyword in call.keywords:
            if (
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value
            ):
                return True
        command = call.args[0]
        if isinstance(command, ast.List | ast.Tuple) and command.elts:
            return bool(self.kinds(command.elts[0], scope))
        return True

    def check_message(self, message: ast.Dict, scope: _Scope) -> None:
        fields = {
            key.value: value
            for key, value in zip(message.keys, message.values, strict=True)
            if isinstance(key, ast.Constant)
        }
        role = fields.get("role")
        if isinstance(role, ast.Constant) and role.value in _SYSTEM_ROLES:
            self.check_system(fields.get("content"), scope)

    def check_system(self, content: ast.expr | None, scope: _Scope) -> None:
        if content is not None and USER in self.kinds(content, scope):
            message = "User input is placed inside the system prompt"
            self.report("AISEC-001", "high", message, content)


def _system_placeholders(tree: ast.Module) -> set[str]:
    """Fields such as `{tone}` in the system part of a LangChain template."""
    fields: set[str] = set()
    for node in ast.walk(tree):
        text = None
        if isinstance(node, ast.Tuple) and len(node.elts) == 2:
            role, text = node.elts
            if not (isinstance(role, ast.Constant) and role.value in _SYSTEM_ROLES):
                continue
        elif (
            isinstance(node, ast.Call)
            and node.args
            and dotted_name(node.func).endswith(
                "SystemMessagePromptTemplate.from_template"
            )
        ):
            text = node.args[0]
        if isinstance(text, ast.Constant) and isinstance(text.value, str):
            fields.update(re.findall(r"(?<!\{)\{(\w+)\}(?!\})", text.value))
    return fields


def _builds_html(node: ast.expr) -> bool:
    """True for text put together from pieces that contain a tag."""
    return isinstance(node, ast.JoinedStr | ast.BinOp | ast.Call) and any(
        isinstance(part, ast.Constant)
        and isinstance(part.value, str)
        and re.search(r"</?[a-zA-Z][^>]*>", part.value)
        for part in ast.walk(node)
    )


def _allows_html(call: ast.Call) -> bool:
    """Streamlit's `st.markdown(text, unsafe_allow_html=True)`."""
    return any(
        k.arg == "unsafe_allow_html"
        and isinstance(k.value, ast.Constant)
        and k.value.value is True
        for k in call.keywords
    )


def _walk_scope(node: ast.AST) -> Iterator[ast.AST]:
    """ast.walk without entering nested functions, classes or lambdas."""
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(
            child
            for child in ast.iter_child_nodes(current)
            if not isinstance(child, FunctionNode | ast.ClassDef | ast.Lambda)
        )


def _is_request_data(node: ast.expr) -> bool:
    """`request.json`, `flask.request.form`, `self.request.body`..."""
    if not isinstance(node, ast.Attribute) or node.attr not in _REQUEST_DATA:
        return False
    return dotted_name(node.value).rpartition(".")[2] in _REQUEST_NAMES


def _agent_settings(tree: ast.Module) -> Iterator[Flow]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                setting = target.attr if isinstance(target, ast.Attribute) else None
                if (setting, node.value.value) in _NO_APPROVAL:
                    message = "Agent acts without human approval"
                    yield Flow("AISEC-006", "medium", message, node.lineno)
        if not isinstance(node, ast.Call):
            continue
        name = dotted_name(node.func).rpartition(".")[2]
        if name in _COMMAND_TOOLS and isinstance(node.func, ast.Name | ast.Attribute):
            message = f"{name} lets the agent run any command"
            yield Flow("AISEC-006", "high", message, node.lineno)
        keywords = {k.arg: k.value for k in node.keywords}
        mode = keywords.get("human_input_mode")
        runs_code = keywords.get("code_execution_config")
        if (
            name == "UserProxyAgent"
            and isinstance(mode, ast.Constant)
            and mode.value == "NEVER"
            and not (isinstance(runs_code, ast.Constant) and runs_code.value is False)
        ):
            message = "Agent runs code without human approval"
            yield Flow("AISEC-006", "medium", message, node.lineno)
        for keyword in node.keywords:
            value = keyword.value
            literal = value.value if isinstance(value, ast.Constant) else None
            if (keyword.arg, literal) in _NO_APPROVAL:
                message = "Agent acts without human approval"
                yield Flow("AISEC-006", "medium", message, node.lineno)
            elif keyword.arg == "tools" and _is_wildcard(value):
                message = "Agent is given every tool"
                yield Flow("AISEC-006", "high", message, node.lineno)
            elif keyword.arg == "code_execution_config" and _without_docker(value):
                message = "Agent code runs outside a container"
                yield Flow("AISEC-006", "high", message, node.lineno)


def _is_wildcard(node: ast.expr) -> bool:
    return isinstance(node, ast.List) and any(
        isinstance(e, ast.Constant) and e.value == "*" for e in node.elts
    )


def _without_docker(node: ast.expr) -> bool:
    return isinstance(node, ast.Dict) and any(
        isinstance(key, ast.Constant)
        and key.value == "use_docker"
        and isinstance(value, ast.Constant)
        and value.value is False
        for key, value in zip(node.keys, node.values, strict=True)
    )


def _endless_loops(tree: ast.Module) -> Iterator[Flow]:
    exits = {"exit", "sys.exit", "quit", "os._exit"}
    for loop in ast.walk(tree):
        if not (
            isinstance(loop, ast.While)
            and isinstance(loop.test, ast.Constant)
            and loop.test.value
        ):
            continue
        calls_model = stops = False
        for statement in loop.body:
            for node in _walk_scope(statement):
                if isinstance(node, ast.Break | ast.Return | ast.Raise):
                    stops = True
                elif isinstance(node, ast.Yield | ast.YieldFrom):
                    stops = True  # the caller decides when to go on
                elif isinstance(node, ast.Call):
                    calls_model |= is_llm_call(node)
                    name = dotted_name(node.func)
                    # A chat waits for a person at every turn.
                    waits = name.rpartition(".")[2] in {"input", "receive_text"}
                    stops |= name in exits or waits
        if calls_model and not stops:
            message = "Endless loop calls the model with no exit"
            yield Flow("AISEC-010", "medium", message, loop.lineno)
