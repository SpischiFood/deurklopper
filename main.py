from collections.abc import Iterable, Iterator
from pathlib import Path
import click
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Attempt:
    """One login attempt, read from one line of the log."""

    when: str
    ip: str
    user: str
    accepted: bool


@click.command()
@click.argument("logfile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def knock(logfile: Path) -> None:
    """Report who knocked on the SSH door in LOGFILE, and who got in."""
    attemptCounter = 0
    SuccesCounter = 0
    for attempt in parse_lines(read_lines(Path(logfile))):
        attemptCounter += 1
        if attempt.accepted:
            SuccesCounter += 1
            print(f"accepted: {attempt.user} from {attempt.ip} at {attempt.when}")

    print(
        f"{attemptCounter} attempts: {attemptCounter - SuccesCounter} failed, {SuccesCounter} accepted"
    )


def read_lines(path: Path) -> Iterator[str]:
    """Yield the lines of a text file one at a time, without the newline."""
    with path.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            yield line.rstrip("\n")


ATTEMPT = re.compile(
    r"""
    ^(?P<time>\S+)\s # 2026-11-23T04:41:17.204611+01:00
    \S+\s # the host name: serre-gw
    sshd\[\d+\]:\s # the program and its process id
    (?P<result>Failed|Accepted)\s # how it ended
    (?:password|publickey)\sfor\s # how the user tried
    (?:invalid\suser\s)? # sshd adds this for a user that does not exist
    (?P<user>\S+)\s # the user name
    from\s(?P<ip>\S+)\s # the address
    port\s\d+\sssh2 # the port and the protocol
    """,
    re.VERBOSE,
)


def parse_line(line: str) -> Attempt | None:
    match = ATTEMPT.match(line)
    if match:
        return Attempt(
            when=match.group("time"),
            ip=match.group("ip"),
            user=match.group("user"),
            accepted=match.group("result") == "Accepted",
        )
    else:
        return None


def parse_lines(lines: Iterable[str]) -> Iterator[Attempt]:
    for line in lines:
        attempt = parse_line(line)
        if attempt is not None:
            yield attempt


if __name__ == "__main__":
    knock()
