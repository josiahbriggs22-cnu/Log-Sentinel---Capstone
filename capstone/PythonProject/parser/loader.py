from parser.auth_parser import parse_auth_log
from parser.access_parser import parse_access_log


def load_events(path: str):
    lower = path.lower()

    if "auth" in lower:
        return parse_auth_log(path)

    if "access" in lower:
        return parse_access_log(path)

    try:
        events = parse_auth_log(path)
        if events:
            return events
    except Exception:
        pass

    try:
        events = parse_access_log(path)
        if events:
            return events
    except Exception:
        pass

    return []