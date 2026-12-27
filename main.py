import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path

import click

Address = IPv4Address | IPv6Address
LAN = ip_network("192.168.1.0/24")


@dataclass(frozen=True)
class Attempt:
    """One login attempt, read from one line of the log."""

    when: datetime
    ip: Address
    user: str
    accepted: bool


@click.command()
@click.argument("logfile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--top", default=5, help="Number of most common addresses")
def knock(logfile: Path, top: int) -> None:
    """Report who knocked on the SSH door in LOGFILE, and who got in."""
    attempts = list(parse_lines(read_lines(Path(logfile))))
    # inside = len([attempt for attempt in attempts if attempt.ip in LAN])
    outside: Counter[Address] = Counter()
    inside: Counter[Address] = Counter()
    users: defaultdict[Address, set[str]] = defaultdict(set)
    for attempt in attempts:
        if attempt.accepted:
            continue
        users[attempt.ip].add(attempt.user)
        if attempt.ip not in LAN:
            outside[attempt.ip] += 1
        else:
            inside[attempt.ip] += 1

    print(f"outside: {outside.total()} failed attempts from {len(outside)} adresses")
    [
        print(f" {address[0]}\t\t{address[1]}\t{len(users[address[0]])} user(s)")
        for address in outside.most_common(top)
    ]
    print(f"inside: {inside.total()} failed attempts from {len(inside)} address(es)")
    [
        print(
            f" {address[0]}\t\t{address[1]}\t{len(users[address[0]])} user(s)\n--users tried from {address[0]}: {sorted(users[address[0]])}"
        )
        for address in inside.most_common(top)
    ]
    for address in outside:
        names_with_space = [username for username in users[address] if " " in username]
        if names_with_space:
            print(
                f"user names with a space, from {address}: {sorted(names_with_space)}"
            )
    # print(f"{len(attempts)} attempts")
    # print(f"first: {attempts[0].when} (timezone: UTC+01:00)")
    # print(f"last: {attempts[-1].when}")
    # print(f"the log covers {timedelta}")
    # print(f"inside: {inside} attempts, outside: {len(attempts) - inside}")


def read_lines(path: Path) -> Iterator[str]:
    """Yield the lines of a text file one at a time, without the newline."""
    with path.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            yield line.rstrip("\n")


ATTEMPT = re.compile(
    r"""
    ^(?P<time>\S+)\s # 2026-11-23T04:41:17.204611+01:00
    \S+\s # the host name: serre-gw
    sshd\[\d+\]:(?::\s.*)?\s # the program and its process id
    (?P<result>Failed|Accepted)\s # how it ended
    (?:password|publickey)\sfor\s # how the user tried
    (?:invalid\suser\s)? # sshd adds this for a user that does not exist
    (?P<user>.*)\s # the user name
    from\s(?P<ip>\S+)\s # the address
    port\s\d+\sssh2 # the port and the protocol
    """,
    re.VERBOSE,
)


def parse_line(line: str) -> Attempt | None:
    match = ATTEMPT.match(line)
    if match:
        return Attempt(
            when=datetime.fromisoformat(match.group("time")),
            ip=ip_address(match.group("ip")),
            user=match.group("user"),
            accepted=match.group("result") == "Accepted",
        )
    else:
        return None


def parse_lines(lines: Iterable[str]) -> Iterator[Attempt]:
    for line in lines:
        try:
            attempt = parse_line(line)
        except ValueError:
            continue

        if attempt is not None:
            yield attempt


if __name__ == "__main__":
    knock()
