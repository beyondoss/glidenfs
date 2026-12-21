"""Evidence steps: each records its own outcome and the rest still run.

A row needs the steps whose outputs its checks read. Derive that set from the check's own code
(the test names, proof names and data keys it mentions) instead of keeping a second list.
"""
from fnmatch import fnmatchcase
from types import FunctionType


class Steps:
    """Run named steps in order. A failed step is recorded and the next one still runs."""

    def __init__(self, plan=None):
        self.plan = plan  # None runs every step
        self.record = {}

    def __call__(self, name, *, fatal=False, enabled=True):
        def run(body):
            if not enabled or (self.plan is not None and name not in self.plan):
                self.record[name] = {"state": "skipped"}
                return
            print(f"Step {name}", flush=True)
            try:
                body()
            except Exception as error:
                reason = str(error) or type(error).__name__
                self.record[name] = {"state": "failed", "error": reason}
                print(f"Step {name} FAILED: {reason}", flush=True)
                if fatal:
                    raise
            else:
                self.record[name] = {"state": "ok"}
        return run

    @property
    def failed(self):
        return {n: s["error"] for n, s in self.record.items() if s["state"] == "failed"}


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (tuple, list, set, frozenset)):
        for item in value:
            yield from strings(item)
    elif isinstance(value, dict):
        for item in (*value.keys(), *value.values()):
            yield from strings(item)


def references(functions):
    """Every string a function, its nested code and the module functions it calls can name."""
    found, seen = set(), set()

    def code(obj, names):
        for const in obj.co_consts:
            if hasattr(const, "co_consts"):
                code(const, names)
            else:
                found.update(strings(const))
        for name in obj.co_names:
            visit(names.get(name))

    def visit(value):
        if isinstance(value, FunctionType):
            if value not in seen:
                seen.add(value)
                code(value.__code__, value.__globals__)
        else:
            found.update(strings(value))

    for function in functions:
        visit(function)
    return found


def close(names, needs):
    """The steps a set of steps needs, transitively."""
    names, todo = set(names), list(names)
    while todo:
        for need in needs.get(todo.pop(), ()):
            if need not in names:
                names.add(need)
                todo.append(need)
    return names


def select(selector, steps, families, needs, always):
    """The steps one `--only` value runs: a family's derived needs or a step-name glob."""
    if selector in families:
        names = families[selector]
    else:
        names = {name for name in steps if fnmatchcase(name, selector)}
    if not names:
        raise ValueError(f"--only {selector!r} matches no family or step; steps are {', '.join(steps)}")
    return close(names | set(always), needs)
