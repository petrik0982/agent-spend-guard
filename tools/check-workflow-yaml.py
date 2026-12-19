"""Reject ambiguous YAML mappings in GitHub Actions workflows (CI-only PyYAML)."""
from pathlib import Path
import sys

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode


def check(node):
    if isinstance(node, MappingNode):
        seen = set()
        for key, value in node.value:
            if not isinstance(key, ScalarNode):
                raise ValueError(f"non-scalar mapping key at line {key.start_mark.line + 1}")
            if key.value in seen:
                raise ValueError(f"duplicate key {key.value!r} at line {key.start_mark.line + 1}")
            seen.add(key.value)
            check(value)
    elif isinstance(node, SequenceNode):
        for item in node.value:
            check(item)


def main(paths):
    failed = False
    for path in paths:
        try:
            documents = list(yaml.compose_all(path.read_text(), Loader=yaml.BaseLoader))
            if len(documents) != 1 or not isinstance(documents[0], MappingNode):
                raise ValueError("expected one workflow mapping")
            check(documents[0])
            print(f"PASS {path}")
        except (OSError, ValueError, yaml.YAMLError) as error:
            print(f"FAIL {path}: {error}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    paths = [Path(arg) for arg in sys.argv[1:]] or sorted(Path(".github/workflows").glob("*.y*ml"))
    if not paths:
        sys.exit("no workflow files found")
    sys.exit(main(paths))
