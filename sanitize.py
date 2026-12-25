import re

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
DEFAULT_LIMIT = 300
FIELD_LIMITS = {"description": 1500}   # CVE descriptions are legitimately long


def clean_text(value: str, limit: int = DEFAULT_LIMIT) -> str:
    value = _CONTROL.sub("", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def clean_obj(obj, key=None):
    if isinstance(obj, str):
        return clean_text(obj, FIELD_LIMITS.get(key, DEFAULT_LIMIT))
    if isinstance(obj, dict):
        return {k: clean_obj(v, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [clean_obj(v, key) for v in obj]
    return obj
