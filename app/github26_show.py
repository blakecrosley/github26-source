"""Set /github26's GraphQL queries as coloured HTML, so a visitor can see what comes back.

The text is the query as it is sent, character for character; only spans are added.
"""
from __future__ import annotations

import re

from markupsafe import Markup, escape

_TOKEN = re.compile(r"\.\.\.|\$\w+|\w+|\s+|.", re.DOTALL)


def coloured(query: str) -> Markup:
    """Mark up one query.

    Args:
        query: The text of a GraphQL query without strings or comments, which
            is all this feature sends.

    Returns:
        Safe HTML: ``<b>`` round every field whose value GitHub sends back,
        ``<i>`` round every value the query is filled in or narrowed with. The
        fields that only lead to others are left plain.
    """
    tokens = _TOKEN.findall(query)
    words = [i for i, token in enumerate(tokens) if not token.isspace()]
    after = {i: tokens[j] for i, j in zip(words, words[1:])}
    out, inside, previous = [], 0, ""       # inside: how many round brackets deep, where arguments are
    for i, token in enumerate(tokens):
        if token.isspace():
            out.append(token)
            continue
        inside += (token == "(") - (token == ")")
        name = token[0].isalnum() or token[0] in "_$"
        if name and inside and after.get(i) != ":":
            out.append(f"<i>{escape(token)}</i>")
        elif name and not inside and previous not in ("...", "on") and after.get(i) not in ("{", "(", ":"):
            out.append(f"<b>{escape(token)}</b>")
        else:
            out.append(str(escape(token)))
        previous = token
    return Markup("".join(out))
