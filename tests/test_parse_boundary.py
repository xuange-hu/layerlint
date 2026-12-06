"""Parse regressions: continuations and FROM flags.

Two shapes the analyser got wrong because the parser handed it the wrong
instructions: a doubed backslash at end of line is an escaped backslash, not
a continuation (the USER was glued onto the next line and lost), and FROM
takes --platform=, which was read as part of the image name.
"""

from layerlint.parse import parse_dockerfile


def test_doubled_backslash_is_not_a_continuation():
    df = parse_dockerfile("<x>", "FROM alpine:3.19\nUSER root\\\\\nRUN echo hi\n")
    assert [(i.directive, i.args) for i in df.instructions] == [
        ("FROM", "alpine:3.19"),
        ("USER", "root\\\\"),
        ("RUN", "echo hi"),
    ]


def test_single_backslash_still_continues():
    df = parse_dockerfile("<x>", "FROM alpine:3.19\nRUN a \\\nb\n")
    d = [(i.directive, i.args) for i in df.instructions]
    assert ("RUN", "a b") in d


def test_from_platform_is_a_flag_not_part_of_the_image():
    df = parse_dockerfile("<x>", "FROM --platform=linux/amd64 node:20 AS build\nFROM build\n")
    first = df.instructions[0]
    assert first.args == "node:20 AS build"
    assert first.flags["platform"] == "linux/amd64"


def test_from_without_a_flag_has_no_platform():
    df = parse_dockerfile("<x>", "FROM alpine:3.19\n")
    assert df.instructions[0].flags == {}