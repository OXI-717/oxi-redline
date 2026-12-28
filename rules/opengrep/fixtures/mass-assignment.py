# Synthetic Opengrep fixture (positive + sanitized cases).
def filter_allowed_fields(payload: dict, allowed: set[str]) -> dict:
    return {k: v for k, v in payload.items() if k in allowed}


def vulnerable_update_profile(request, user):
    payload = request.get_json()
    for key, value in payload.items():
        # ruleid: oxi-redline.py.mass-assignment
        setattr(user, key, value)
    return user


def safe_update_profile(request, user):
    clean = filter_allowed_fields(request.get_json(), {"display_name"})
    for key, value in clean.items():
        # ok: oxi-redline.py.mass-assignment
        setattr(user, key, value)
    return user
