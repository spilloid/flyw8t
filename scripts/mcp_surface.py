"""Inventory Flyw8t's production entry points without loading parity declarations.

This is a structural Rust source reader for the patterns in this repository.
It rejects route registrations whose mounting or method cannot be established.
It does not prove that an endpoint is reachable or that an action is authorized.
"""
from collections import defaultdict
from pathlib import Path
import re

# Retain token spelling. Ignore whitespace and comments, and keep Rust raw
# strings and ordinary strings indivisible even if they contain fake Rust.
TOKEN = re.compile(
    r'//[^\n]*|/\*|(?:br|r)(?P<hashes>\#*)"(?s:.*?)"(?P=hashes)'
    r'|b?"(?:\\[\s\S]|[^"\\])*"|b?\'(?:\\.|[^\'\\])\'|[\w]+|::|->|=>|==|&&|\S'
)
OPEN = {"(": ")", "[": "]", "{": "}"}
METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace", "connect"}
ROUTER_CALLS = {"route", "merge", "nest", "nest_service", "route_service", "fallback", "fallback_service"}


def lex(source):
    tokens = []
    pos = 0
    while match := TOKEN.search(source, pos):
        token = match[0]
        pos = match.end()
        if token == "/*":
            depth = 1
            for comment in re.finditer(r"/\*|\*/", source[pos:]):
                depth += 1 if comment[0] == "/*" else -1
                if not depth:
                    pos += comment.end()
                    break
            else:
                raise ValueError("unterminated block comment")
        elif not token.startswith("//"):
            tokens.append(token)
    return tokens


def balanced(tokens, index):
    """Index of the closer, including nested delimiters."""
    stack = [OPEN[tokens[index]]]
    for cursor in range(index + 1, len(tokens)):
        token = tokens[cursor]
        if token in OPEN:
            stack.append(OPEN[token])
        elif token == stack[-1]:
            stack.pop()
            if not stack:
                return cursor
    raise ValueError(f"unclosed delimiter at {tokens[max(0, index - 4):index + 4]}")


def split(items, separator, generics=False):
    """Split arguments or fields outside groups."""
    start = index = angle = 0
    while index < len(items):
        token = items[index]
        if token in OPEN:
            index = balanced(items, index)
        elif token == "<" and generics:
            angle += 1
        elif token == ">" and generics:
            angle -= 1
        elif token == separator and angle == 0:
            yield items[start:index]
            start = index + 1
        index += 1
    if start < len(items):
        yield items[start:]


def production(source):
    """Elide standalone #[cfg(test)] blocks and functions."""
    tokens = lex(source)
    index = 0
    while index < len(tokens):
        if tokens[index:index + 7] == ["#", "[", "cfg", "(", "test", ")", "]"]:
            end = tokens.index("{", index + 7)
            del tokens[index:balanced(tokens, end) + 1]
        else:
            index += 1
    return tokens


def compact(tokens):
    return " ".join(tokens)


def ident(token):
    return re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", token) is not None


def literal(tokens, context):
    if len(tokens) != 1 or not re.fullmatch(r'"[^"\\]*"', tokens[0]):
        raise ValueError(f"{context} requires an explicit string literal: {compact(tokens)}")
    return tokens[0][1:-1]


def rust_files(root, crate):
    src = root / "crates" / f"flyw8t-{crate}" / "src"
    return {
        path.relative_to(root).as_posix(): production(path.read_text(encoding="utf-8"))
        for path in sorted(src.rglob("*.rs"))
    }


def module(path):
    bits = Path(path).parts
    components = Path(*bits[3:]).with_suffix("").parts
    return "::".join(components[:-1] if components[-1] in {"lib", "mod"} else components)


def functions(tokens):
    """Read declarations and bodies used by the router and their handlers."""
    for index, token in enumerate(tokens[:-2]):
        if token != "fn" or not ident(tokens[index + 1]) or tokens[index + 2] != "(":
            continue
        close = balanced(tokens, index + 2)
        for end in range(close + 1, len(tokens)):
            if tokens[end] == "{":
                yield tokens[index + 1], tokens[index + 3:close], tokens[end + 1:balanced(tokens, end)]
                break
            if tokens[end] == ";":
                break


def method_chain(items):
    """Read e.g. get(handler).layer(...).post(other)."""
    index = 0
    while index < len(items):
        opener = items.index("(", index)
        method = items[opener - 1]
        if not re.fullmatch(r"(?:\w+ :: )*\w+", compact(items[index:opener])):
            raise ValueError(f"unsupported method router: {compact(items)}")
        close = balanced(items, opener)
        args = list(split(items[opener + 1:close], ","))
        if method in METHODS and len(args) == 1:
            yield method, args[0]
        elif method not in {"layer", "route_layer"}:
            raise ValueError(f"unsupported method router: {compact(items)}")
        index = close + 1
        if index < len(items):
            if items[index] != ".":
                raise ValueError(f"unsupported method router: {compact(items)}")
            index += 1


def route_surface(files):
    defs = {
        (module(path), name): (path, args, body)
        for path, tokens in files.items()
        for name, args, body in functions(tokens)
    }
    rows = {}
    mounted = defaultdict(int)

    def scan(location, conditions=(), chain=()):
        if location in chain or location not in defs:
            raise ValueError(f"cannot resolve router {location}")
        path, _, tokens = defs[location]
        statement = 0
        for index, token in enumerate(tokens):
            if token == ";":
                statement = index + 1
            if token != "." or index + 2 >= len(tokens):
                continue
            call = tokens[index + 1]
            if call not in ROUTER_CALLS or tokens[index + 2] != "(":
                continue
            mounted[path, call] += 1
            end = balanced(tokens, index + 2)
            args = list(split(tokens[index + 3:end], ","))
            cfg = tuple(re.findall(r"# \[ cfg \( (.*?) \) \]", compact(tokens[statement:index])))
            gates = (*conditions, *cfg)
            if call == "merge" and len(args) == 1 and args[0][-2:] == ["(", ")"]:
                destination = "".join(args[0][:-2]).removeprefix("crate::")
                scan(tuple(destination.rsplit("::", 1)) if "::" in destination else (location[0], destination),
                     gates, (*chain, location))
                continue
            if call != "route" or len(args) != 2:
                raise ValueError(f"{path}: unsupported router registration {call}")
            url = literal(args[0], path)
            methods = list(method_chain(args[1]))
            if not methods:
                raise ValueError(f"{path}: no HTTP methods for {url}")
            for method, handler in methods:
                key = f"{method.upper()} {url}"
                if key in rows:
                    raise ValueError(f"duplicate route: {key}")
                target = "".join(handler).removeprefix("crate::")
                name = tuple(target.rsplit("::", 1)) if "::" in target else (location[0], target)
                definition = defs.get(name)
                display = "::".join(part for part in name if part) if definition else compact(handler)
                rows[key] = f"{display} @ {definition[0] if definition else path}"
                if gates:
                    rows[key] += f" [{', '.join(gates)}]"

    scan(("", "router"))
    for path, tokens in files.items():
        for call in ROUTER_CALLS:
            actual = sum(tokens[i:i + 3] == [".", call, "("] for i in range(len(tokens) - 2))
            if actual != mounted[path, call]:
                raise ValueError(f"{path}: {actual - mounted[path, call]} unaccounted .{call}() call(s)")
    return rows


def type_defs(files):
    for path, tokens in files.items():
        for index in range(0, len(tokens) - 2):
            kind, name, opener = tokens[index:index + 3]
            if kind in {"enum", "struct"} and ident(name) and opener == "{":
                end = balanced(tokens, index + 2)
                start = index
                while start and tokens[start - 1] not in {"}", "{", ";"}:
                    start -= 1
                yield path, kind, name, tokens[start:index], list(split(tokens[index + 3:end], ",", True))


def without_attributes(item):
    index = 0
    while item[index:index + 2] == ["#", "["]:
        index = balanced(item, index + 1) + 1
    return item[:index], item[index:]


def shape(rows, prefix, path, name, attrs, items, is_enum=False):
    qualified = "::".join((module(path), name)).lstrip(":")
    for item in items:
        options, body = without_attributes(item)
        if body and body[0] == "pub":
            body = body[(balanced(body, 1) + 1) if body[1:2] == ["("] else 1:]
        if not body or not ident(body[0]):
            raise ValueError(f"{path}: unsupported field or variant {item}")
        key = f"{prefix}:{qualified}::{body[0]}"
        if key in rows:
            raise ValueError(f"duplicate {key}")
        # Include enum-level serde tagging and field/variant serialization
        # attributes. Include Option, defaults and flatten in the type shape.
        serde = re.findall(r"# \[ (?:serde|cfg) \( (.*?) \) \]", compact(attrs))
        rows[key] = f"{path}: {compact(options + body[1:]) or ('unit' if is_enum else 'value')}"
        if serde:
            rows[key] += f" [{', '.join(serde)}]"


def form_choices(rows, path, name, body):
    """Capture match arms on form values even when one handler mounts them."""
    pattern = r'form \. get \( "([^"]+)" \)'
    source = compact(body)
    aliases = {
        var: field
        for var, field in re.findall(rf"let (\w+) = {pattern}", source)
    }
    for index, token in enumerate(body):
        if token != "match":
            continue
        opener = next((i for i in range(index + 1, len(body)) if body[i] in {"{", ";"}), None)
        if opener is None or body[opener] != "{":
            continue
        expression = compact(body[index + 1:opener])
        match = re.match(pattern, expression)
        field = match[1] if match else aliases.get(expression)
        if field is None:
            continue
        # Skip each arm body while looking for the next pattern. A string
        # inside an expression's block belongs to that expression.
        end = balanced(body, opener)
        pattern_start = opener + 1
        cursor = pattern_start
        while cursor < end:
            if body[cursor] == "=>":
                values = re.findall(r'"([^"]+)"', compact(body[pattern_start:cursor]))
                for value in values:
                    rows[f"choice:{module(path)}::{name}::{field}={value}"] = path
                cursor += 1
                if body[cursor] == "{":
                    cursor = balanced(body, cursor) + 1
                    if body[cursor] == ",":
                        cursor += 1
                else:
                    while cursor < end and body[cursor] != ",":
                        if body[cursor] in OPEN:
                            cursor = balanced(body, cursor)
                        cursor += 1
                    cursor += 1
                pattern_start = cursor
                continue
            if body[cursor] in OPEN:
                cursor = balanced(body, cursor)
            cursor += 1


def requests_and_commands(files, protocol, technician, agent, signing=None):
    rows = {}
    # Identify JSON and query types directly from their actual extractors.
    request_types = set()
    pattern = re.compile(r"\b(?:Json|Query) < (\w+) >")
    for path, tokens in files.items():
        for name, args, body in functions(tokens):
            request_types.update(pattern.findall(compact(args)))
            form_choices(rows, path, name, body)
            # The dynamic form wrapper accepts keys via get/all. Include
            # literal field checks even when a helper handles the rest.
            for idx in range(len(body) - 4):
                if body[idx:idx + 2] == ["form", "."] and body[idx + 2] in {"get", "all"} and body[idx + 3] == "(":
                    try:
                        field = literal(body[idx + 4:balanced(body, idx + 3)], path)
                    except ValueError:
                        continue
                    rows[f"field:{module(path)}::{name}::{field}"] = f"{path}: Form.{body[idx + 2]}"
    realms = [
        (files, {"In": "support.rs", "Opening": "desktop_admission.rs",
                 "BrowserMessage": "terminal_session.rs", "BrowserInput": "terminal_session.rs"}),
        (protocol, {"DesktopInput": "desktop.rs", "DesktopEvent": "desktop.rs",
                    "TerminalAccount": "terminal.rs", "Capability": "desktop.rs",
                    "ConsentMode": "desktop.rs"}),
        (technician, {"Intent": "launch.rs", "Mode": "assist.rs", "Event": "ui.rs",
                      "RdpEvent": "rdp.rs", "ShadowMode": "sessions.rs",
                      "ConsoleAccess": "sessions.rs"}),
        (agent, {name: "main.rs" for name in (
            "Command", "TrustCmd", "UpdateTrustCmd", "TerminalPolicyCmd", "DesktopPolicyCmd", "ServiceCmd"
        )}),
    ]
    for realm, names in realms:
        for path, kind, name, attrs, items in type_defs(realm):
            if Path(path).name == names.get(name) and kind == "enum":
                shape(rows, "command", path, name, attrs, items, True)
            elif realm is files and name in request_types:
                shape(rows, "field", path, name, attrs, items, kind == "enum")
    for path, kind, name, attrs, items in type_defs(signing or {}):
        if kind == "enum" and re.search(r"derive \( .*?\bSubcommand\b", compact(attrs)):
            commands = {}
            shape(commands, "command", path, name, attrs, items, True)
            rows.update({key.replace("command:", "command:sign::", 1): value
                         for key, value in commands.items()})
    for path, tokens in technician.items():
        if Path(path).name == "ui.rs":
            text = compact(tokens)
            for control, label in re.findall(r'child \( \w+ , "(BUTTON|COMBOBOX)" , "([^"]+)"', text):
                rows[f"native:control:{control}::{label}"] = path
            for label in re.findall(r'SetWindowTextW \( self \. button , wide \( "([^"]+)"', text):
                rows[f"native:control:action::{label}"] = path
        if Path(path).name == "main.rs":
            for flag in sorted(set(re.findall(r'== "(--[a-z-]+)"', compact(tokens)))):
                rows[f"native:{flag}"] = path
    return rows


def catalog_surface(protocol):
    rows = {}
    path = next(path for path in protocol if path.endswith("/catalog.rs"))
    variants = next(items for file, kind, name, _, items in type_defs(protocol)
                    if file == path and kind == "enum" and name == "Action")
    for item in variants:
        attrs, body = without_attributes(item)
        match = re.search(r'serde \( rename = "([^"]+)"', compact(attrs))
        if match is None:
            raise ValueError(f"{path}: catalog action without explicit wire name: {compact(item)}")
        key = f"catalog:{match[1]}"
        if key in rows:
            raise ValueError(f"duplicate {key}")
        rows[key] = f"{path}: {compact(body)}"
    registered = re.findall(r'ActionInfo \{ name : "([^"]+)"', compact(protocol[path]))
    if sorted(registered) != sorted(key.partition(":")[2] for key in rows):
        raise ValueError(f"{path}: typed catalog actions differ from published CATALOG")
    tokens = protocol[path]
    for i, token in enumerate(tokens):
        if token == "ActionInfo" and tokens[i + 1:i + 4] == ["{", "name", ":"]:
            end = balanced(tokens, i + 1)
            key = "catalog:" + literal(tokens[i + 4:i + 5], path)
            fields = [field for field in split(tokens[i + 2:end], ",")
                      if field and field[0] not in {"name", "title", "description"}]
            rows[key] += " | " + ", ".join(compact(field) for field in fields)
    return rows


def ui_surface(web):
    """Record stable selectors, route links, and forms from Leptos templates."""
    found = defaultdict(set)
    for path, tokens in web.items():
        for name, _, body in functions(tokens):
            for index, token in enumerate(body[:-3]):
                if token != "<" or body[index + 1] not in {"a", "button", "form", "input", "select", "textarea"}:
                    continue
                tag = body[index + 1]
                attrs = {}
                cursor = index + 2
                while cursor < len(body) - 2 and body[cursor] != ">":
                    start = cursor
                    while body[cursor + 1:cursor + 2] == ["-"]:
                        cursor += 2
                    attr = "".join(body[start:cursor + 1])
                    if attr.startswith("data-") or attr in {"id", "href", "action", "method", "name", "value", "formaction"}:
                        if body[cursor + 1:cursor + 2] == ["="]:
                            val = body[cursor + 2]
                            if val.startswith('"'):
                                attrs[attr] = val[1:-1]
                            elif val == "format" and body[cursor + 3:cursor + 5] == ["!", "("]:
                                attrs[attr] = body[cursor + 5].strip('"')
                            elif attr == "action":
                                attrs[attr] = val
                            elif attr.startswith("data-"):
                                attrs[attr] = "*"  # Bound at runtime, but the selector is stable.
                    if body[cursor] in OPEN:
                        cursor = balanced(body, cursor)
                    cursor += 1
                if tag == "form" and "action" in attrs:
                    key = f"form:{attrs.get('method', 'get').upper()} {attrs['action']}"
                    found[f"ui:{module(path)}::{name}::{key}"].add(path)
                if tag in {"button", "a", "form"}:
                    for attr, val in attrs.items():
                        if (attr == "href" and val.startswith(("/", "flyw8t://"))) or attr.startswith("data-") or attr in {"id", "formaction"}:
                            found[f"ui:{module(path)}::{name}::{tag}[{attr}={val}]"].add(path)
                if tag in {"button", "input", "select", "textarea"} and "name" in attrs:
                    val = attrs.get("value", "") if tag == "button" else ""
                    found[f"ui:{module(path)}::{name}::{tag}[name={attrs['name']}{' value=' + val if val else ''}]"].add(path)
    return {key: ", ".join(sorted(paths)) for key, paths in found.items()}


def surface(root: Path) -> dict[str, str]:
    server = rust_files(root, "server")
    protocol = rust_files(root, "protocol")
    product = route_surface(server)
    product.update(requests_and_commands(server, protocol, rust_files(root, "technician"),
                                         rust_files(root, "agent"), rust_files(root, "sign")))
    product.update(catalog_surface(protocol))
    product.update(ui_surface(rust_files(root, "web")))
    return dict(sorted(product.items()))
