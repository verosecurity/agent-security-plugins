#!/usr/bin/env python3
"""Add one entry to an agent's JSON config file without printing the rest of the file.

  edit_config.py set FILE --key K [--key K2 ...] --value V
  edit_config.py append FILE --key K [--key K2 ...] --value V [--value V2 ...]
  --value-file F in place of --value reads one JSON value from F. Use it in Windows PowerShell,
  which drops the double quotes inside arguments.

`set` puts V at the key path, creating objects on the way. `append` adds each V to the list at
the key path, skipping values already there. One --key per level, so keys that contain dots
(VS Code's "chat.tools.terminal.autoApprove") stay whole. V is read as JSON when it parses
(true, {"url": "..."}), and as a plain string otherwise (Bash(npm test)).

Only what changed is printed: the other entries, which may hold keys, never reach the chat.
A missing file is created. A file with comments or trailing commas (VS Code's JSONC) is left
untouched, and the entry is printed for the user to paste, since rewriting would drop them.

Python 3.9+, standard library only.
"""
import argparse
import json
import os
import sys
import tempfile


def parse_value(v: str):
    try:
        return json.loads(v)
    except ValueError:
        if v.lstrip()[:1] in ("{", "["):  # most likely JSON whose quotes the shell dropped
            print("NOT CHANGED: --value starts like JSON but doesn't parse. If you are in Windows PowerShell,")
            print("it dropped the quotes: write the JSON to a file and pass --value-file <file> instead.")
            sys.exit(3)
        return v


def nest(keys: list, value):
    for k in reversed(keys):
        value = {k: value}
    return value


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):  # a Windows pipe defaults to the ANSI code page, which can't print every name
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Add one entry to a JSON config file, printing only the change.")
    ap.add_argument("action", choices=["set", "append"])
    ap.add_argument("file")
    ap.add_argument("--key", action="append", required=True, help="one per level of the path")
    ap.add_argument("--value", action="append")
    ap.add_argument("--value-file", help="read one JSON value from this file instead of --value")
    args = ap.parse_args()
    if bool(args.value) == bool(args.value_file):
        ap.error("give --value or --value-file")
    # A dotfile manager may link the config elsewhere; replacing the link would cut it off from its source.
    path = os.path.realpath(os.path.expanduser(args.file))
    if args.value_file:
        try:
            with open(os.path.expanduser(args.value_file), encoding="utf-8-sig") as f:
                values = [json.load(f)]
        except (OSError, ValueError) as e:
            print("NOT CHANGED: couldn't read JSON from %s (%s)." % (args.value_file, e))
            return 3
    else:
        values = [parse_value(v) for v in args.value]
    if args.action == "set" and len(values) != 1:
        ap.error("set takes exactly one --value")
    entry = nest(args.key, values[0] if args.action == "set" else values)

    data = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
        if text.strip():
            try:
                data = json.loads(text)
            except ValueError:
                inner = [line[2:] for line in json.dumps(entry, indent=2).splitlines()[1:-1]]
                print("NOT CHANGED: %s has comments or isn't plain JSON, so it was not rewritten." % path)
                print("Ask the user to paste these lines inside the file's outer { }, adding a comma after")
                print("the entry before them. If \"%s\" is already in the file, add only the part inside it." %
                      args.key[0])
                print("\n".join(inner))
                return 3
    if not isinstance(data, dict):
        print("NOT CHANGED: %s does not hold a JSON object." % path)
        return 3

    cur = data
    for i, k in enumerate(args.key[:-1]):
        nxt = cur.setdefault(k, {})
        if not isinstance(nxt, dict):
            print("NOT CHANGED: %s is not an object in %s." % (" > ".join(args.key[:i + 1]), path))
            return 3
        cur = nxt
    last = args.key[-1]
    if args.action == "set":
        report = {"set": " > ".join(args.key), "to": values[0]}
        if last in cur:  # say so without showing the old value, which may hold a key
            report["note"] = "replaced an existing entry with the same name"
        cur[last] = values[0]
    else:
        items = cur.setdefault(last, [])
        if not isinstance(items, list):
            print("NOT CHANGED: %s is not a list in %s." % (" > ".join(args.key), path))
            return 3
        added = [v for v in values if v not in items]
        items.extend(added)
        report = {"list": " > ".join(args.key), "added": added,
                  "already there": [v for v in values if v not in added]}

    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    mode = os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o600
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".edit_config.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except OSError as e:  # on Windows, another program holding the file open blocks the replace
        if os.path.exists(tmp):
            os.remove(tmp)
        print("NOT CHANGED: couldn't write %s (%s). Close programs using it and try again." % (path, e.strerror or e))
        return 3
    print("CHANGED: %s" % path)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
