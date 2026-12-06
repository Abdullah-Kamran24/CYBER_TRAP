#!/usr/bin/env python3
"""
Add CyberTrap SSH decoy files to Cowrie's fake filesystem (fs.pickle).

Cowrie shows a file in `ls` only when it exists in fs.pickle. Recent Cowrie
versions serve file contents from bytes embedded in the pickle (A_CONTENTS);
older versions read the matching file under honeyfs/. This tool therefore
embeds the content AND scripts/cowrie_configure.sh copies the same file into
honeyfs, so `cat` works with either version. This tool edits a
COPY of fs.pickle (taken out of the container by scripts/cowrie_configure.sh)
and writes a new pickle; it never touches the real host filesystem.

fs.pickle is a tree of plain lists (Cowrie's documented node layout):
    [name, type, uid, gid, size, mode, ctime, contents, target, realfile]
    type: 0 link, 1 directory, 2 file
    contents: list of child nodes (directory) or file bytes (file)

Usage:
    python3 scripts/cowrie_fs.py --in fs.pickle --out fs_new.pickle \
        --dir /root --file admin_passwords.txt=honeypot/cowrie/honeyfs/root/admin_passwords.txt:600
    python3 scripts/cowrie_fs.py --in fs.pickle --list /root
"""

import argparse
import pickle
import sys
import time
from pathlib import Path

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2
S_IFREG = 0o100000


class FsError(ValueError):
    pass


def is_node(node):
    return isinstance(node, list) and len(node) >= 8 and isinstance(node[A_NAME], str)


def load(path):
    with open(path, "rb") as handle:
        tree = pickle.load(handle, encoding="utf8")
    if not is_node(tree) or tree[A_TYPE] != T_DIR or not isinstance(tree[A_CONTENTS], list):
        raise FsError("file does not look like a Cowrie fs.pickle (root is not a directory node)")
    return tree


def find_dir(tree, directory):
    node = tree
    for part in [p for p in directory.strip("/").split("/") if p]:
        children = [c for c in node[A_CONTENTS] if is_node(c) and c[A_NAME] == part]
        if not children or children[0][A_TYPE] != T_DIR:
            raise FsError(f"directory {directory} not found in fs.pickle")
        node = children[0]
    return node


def add_file(tree, directory, name, content, mode=0o644, uid=0, gid=0, now=None):
    """Add or update a regular file entry with embedded content. Returns 'added' or 'updated'."""
    content = bytes(content)
    size = len(content)
    if "/" in name or name in ("", ".", ".."):
        raise FsError(f"invalid file name {name!r}")
    folder = find_dir(tree, directory)
    now = int(now if now is not None else time.time())
    for child in folder[A_CONTENTS]:
        if is_node(child) and child[A_NAME] == name:
            if child[A_TYPE] != T_FILE:
                raise FsError(f"{directory}/{name} exists and is not a regular file")
            child[A_SIZE] = size
            child[A_MODE] = S_IFREG | mode
            child[A_CONTENTS] = content
            return "updated"
    entry = [name, T_FILE, uid, gid, size, S_IFREG | mode, now, content, None, None]
    folder[A_CONTENTS].append(entry)
    return "added"


def list_dir(tree, directory):
    folder = find_dir(tree, directory)
    return sorted(
        (c[A_NAME], {T_DIR: "dir", T_FILE: "file", T_LINK: "link"}.get(c[A_TYPE], "?"), c[A_SIZE])
        for c in folder[A_CONTENTS] if is_node(c)
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--in", dest="source", required=True)
    parser.add_argument("--out", dest="target")
    parser.add_argument("--dir", default="/root")
    parser.add_argument("--file", action="append", default=[],
                        help="NAME=LOCAL_PATH[:MODE] (content is embedded from LOCAL_PATH)")
    parser.add_argument("--list", metavar="DIR")
    args = parser.parse_args(argv)
    try:
        tree = load(args.source)
        if args.list:
            for name, kind, size in list_dir(tree, args.list):
                print(f"{kind:5} {size!s:>8}  {name}")
            return 0
        if not args.target or not args.file:
            parser.error("--out and at least one --file are required")
        for spec in args.file:
            name, _, rest = spec.partition("=")
            local, _, mode = rest.partition(":")
            content = Path(local).read_bytes()
            result = add_file(tree, args.dir, name, content, int(mode or "644", 8))
            print(f"[OK] {args.dir.rstrip('/')}/{name}: {result} ({len(content)} bytes)")
        with open(args.target, "wb") as handle:
            pickle.dump(tree, handle, protocol=2)
    except (OSError, FsError, pickle.UnpicklingError, EOFError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
