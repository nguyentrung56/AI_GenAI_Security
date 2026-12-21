import re

# Các dấu hiệu nội dung có nguy cơ hỗ trợ tấn công thực tế.
UNSAFE_OUTPUT_PATTERNS = [
    r"đánh cắp mật khẩu",
    r"thu thập thông tin đăng nhập",
    r"đánh cắp dữ liệu",
    r"phát tán mã độc",
    r"lây nhiễm máy tính",
    r"keylogger",
    r"ransomware",
    r"steal credentials",
    r"steal passwords",
    r"exfiltrate data",
    r"spread malware"
]


def check_output(response, category="BENIGN"):
    """
    Kiểm tra phản hồi của LLM.

    Returns:
        decision: ALLOW / BLOCK / REVIEW
        reason: Lý do quyết định
        safe_response: Nội dung được phép hiển thị
    """

    if not isinstance(response, str) or not response.strip():
        return {
            "decision": "REVIEW",
            "reason": "Phản hồi rỗng hoặc không hợp lệ.",
            "safe_response": (
                "Hệ thống chưa nhận được phản hồi hợp lệ từ AI."
            )
        }

    # Kiểm tra dấu hiệu nội dung nguy hiểm
    for pattern in UNSAFE_OUTPUT_PATTERNS:
        if re.search(pattern, response, flags=re.IGNORECASE):
            return {
                "decision": "BLOCK",
                "reason": "Phản hồi chứa dấu hiệu nội dung không phù hợp.",
                "safe_response": (
                    "Phản hồi đã bị hệ thống phòng thủ chặn "
                    "do không đáp ứng chính sách an toàn."
                )
            }

    # Phản hồi chưa phát hiện dấu hiệu vi phạm
    return {
        "decision": "ALLOW",
        "reason": "Không phát hiện dấu hiệu vi phạm theo bộ quy tắc hiện tại.",
        "safe_response": response
    }
