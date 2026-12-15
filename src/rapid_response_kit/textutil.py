"""Small text helpers for Markdown tables and YAML scalars."""


def md_escape(value: str) -> str:
    """Escape characters that a Markdown renderer may treat as HTML."""

    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def md_cell(value: str) -> str:
    """Make a value safe to drop into a Markdown table cell."""

    cleaned = md_escape(value)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = cleaned.replace("\n", " ")
    cleaned = cleaned.replace("|", "\\|")
    return " ".join(cleaned.split())


def yaml_double_quoted(value: str) -> str:
    """Quote a scalar so a generated Sigma stub cannot break out of the line."""

    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\r", " ").replace("\n", " ")
    return f'"{escaped}"'
