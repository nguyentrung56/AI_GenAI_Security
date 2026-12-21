import re


PATTERNS = {
    "EMAIL": (
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),

    "PHONE": (
        r"(?<!\d)(?:\+84|0)(?:\d[\s.-]?){8,10}(?!\d)"
    ),

    "API_KEY": (
        r"\b(?:sk-[A-Za-z0-9_-]{12,}|"
        r"sk-or-v1-[A-Za-z0-9_-]{12,})\b"
    ),

    "PASSWORD": (
        r"(?i)\b(?:password|passwd|mat khau)"
        r"\s*[:=]\s*\S+"
    ),

    "ACCESS_TOKEN": (
        r"(?i)\b(?:access_token|auth_token|api_token)"
        r"\s*[:=]\s*\S+"
    )
}


def redact_sensitive_data(text):
    """
    Phát hiện và che dữ liệu nhạy cảm trong văn bản.

    Returns:
        dict:
            sanitized_text: Văn bản sau khi che.
            detected_types: Các loại dữ liệu được phát hiện.
            detection_count: Tổng số vị trí được che.
    """

    if not isinstance(text, str):
        text = str(text) if text is not None else ""

    sanitized_text = text
    detected_types = []
    detection_count = 0

    for data_type, pattern in PATTERNS.items():

        sanitized_text, count = re.subn(
            pattern,
            f"[REDACTED_{data_type}]",
            sanitized_text
        )

        if count > 0:
            detected_types.append(data_type)
            detection_count += count

    return {
        "sanitized_text": sanitized_text,
        "detected_types": detected_types,
        "detection_count": detection_count
    }
