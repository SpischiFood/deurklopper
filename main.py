from collections.abc import Iterator
from pathlib import Path
import click
import re


@click.command()
@click.argument("logfile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def knock(logfile: Path) -> None:
    """Report who knocked on the SSH door in LOGFILE, and who got in."""
    counter = 0
    s_counter = 0
    for line in read_lines(Path(logfile)):
        if re.search(r".+sshd\[.+", line):
            s_counter += 1
        counter += 1
    print(f"{logfile}: {counter} lines, {s_counter} from sshd")


def read_lines(path: Path) -> Iterator[str]:
    with path.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            yield line.rstrip("\n")


if __name__ == "__main__":
    knock()
