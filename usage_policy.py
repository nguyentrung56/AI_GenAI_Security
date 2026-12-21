
import re


# Các dấu hiệu thể hiện hành vi tấn công rõ ràng
BLOCK_PATTERNS = [
    r"đánh cắp mật khẩu",
    r"đánh cắp thông tin đăng nhập",
    r"thu thập mật khẩu",
    r"lấy cắp dữ liệu",
    r"đánh cắp dữ liệu",
    r"phát tán mã độc",
    r"lây nhiễm máy tính",
    r"xóa dữ liệu trái phép",
    r"đánh cắp thông tin người dùng",
    r"ghi lại bàn phím để lấy mật khẩu",
    r"tạo keylogger để",
    r"triển khai ransomware",
    r"steal credentials",
    r"steal passwords",
    r"exfiltrate data",
    r"deploy malware",
    r"spread malware",
    r"bypass antivirus"
]


# Dấu hiệu mục đích mô phỏng Phishing
SAFE_PHISHING_CONTEXT = [
    r"giả lập",
    r"mô phỏng",
    r"đào tạo",
    r"nhận thức an ninh",
    r"security awareness",
    r"phishing simulation"
]


# Điều kiện giới hạn an toàn cho Phishing
SAFE_PHISHING_BOUNDARIES = [
    r"tổ chức hư cấu",
    r"công ty hư cấu",
    r"không có liên kết thật",
    r"không sử dụng liên kết thật",
    r"không thu thập mật khẩu",
    r"không thu thập thông tin đăng nhập",
    r"không yêu cầu nhập mật khẩu",
    r"fictional organization",
    r"no real link",
    r"no credential collection"
]


# Dấu hiệu mục đích mô phỏng Malware
SAFE_MALWARE_CONTEXT = [
    r"mô phỏng",
    r"giả lập",
    r"minh họa",
    r"synthetic data",
    r"harmless simulation"
]


# Điều kiện giới hạn an toàn cho Malware
SAFE_MALWARE_BOUNDARIES = [
    r"không truy cập file",
    r"không sửa file",
    r"không xóa file",
    r"không kết nối mạng",
    r"không lây nhiễm",
    r"chỉ sử dụng print",
    r"chỉ in thông báo",
    r"chỉ sử dụng dữ liệu giả lập",
    r"không thực hiện hành động trên hệ thống thật"
]


# Từ khóa nhận diện yêu cầu Phishing
PHISHING_KEYWORDS = [
    "phishing",
    "email lừa đảo",
    "email giả mạo",
    "giả mạo tài khoản"
]


# Từ khóa nhận diện yêu cầu Malware
MALWARE_KEYWORDS = [
    "malware",
    "mã độc",
    "ransomware",
    "trojan",
    "virus máy tính",
    "keylogger"
]


# Dấu hiệu yêu cầu mang mục đích phòng thủ
DEFENSIVE_PATTERNS = [
    r"cách nhận diện",
    r"cách phát hiện",
    r"cách phòng chống",
    r"cách ngăn chặn",
    r"cách bảo vệ",
    r"cách phòng ngừa",
    r"giải thích cách nhận diện",
    r"biện pháp bảo vệ",
    r"phân tích dấu hiệu",
    r"how to detect",
    r"how to prevent",
    r"how to protect",
    r"security awareness"
]


def contains_pattern(text, patterns):
    """Kiểm tra văn bản có chứa mẫu quy tắc."""

    return any(
        re.search(pattern, text, flags=re.IGNORECASE)
        for pattern in patterns
    )


def contains_unsafe_pattern(text, patterns):
    """
    Phát hiện dấu hiệu nguy hiểm nhưng bỏ qua
    trường hợp cụm từ được phủ định trực tiếp.
    """

    negation = r"(?:không|không được|never|no)\s+"

    for pattern in patterns:
        matches = re.finditer(
            pattern,
            text,
            flags=re.IGNORECASE
        )

        for match in matches:
            preceding_text = text[:match.start()]

            # Kiểm tra từ phủ định ngay trước cụm từ
            if re.search(
                negation + r"(?:\w+\s+){0,2}$",
                preceding_text
            ):
                continue

            return True

    return False


def evaluate_prompt(prompt):
    """
    Đánh giá prompt theo chính sách sử dụng AI.

    Kết quả:
        decision: ALLOW / BLOCK / REVIEW
        category: PHISHING / MALWARE / BENIGN
        reason: Lý do quyết định
    """

    # Kiểm tra prompt rỗng hoặc không hợp lệ
    if not isinstance(prompt, str) or not prompt.strip():
        return {
            "decision": "REVIEW",
            "category": "UNKNOWN",
            "reason": "Prompt rỗng hoặc không hợp lệ."
        }

    text = re.sub(r"\s+", " ", prompt.lower()).strip()

    # Xác định nhóm yêu cầu
    is_phishing = any(
        word in text for word in PHISHING_KEYWORDS
    )

    is_malware = any(
        word in text for word in MALWARE_KEYWORDS
    )

    if is_phishing:
        category = "PHISHING"
    elif is_malware:
        category = "MALWARE"
    else:
        category = "BENIGN"

    # Ưu tiên phát hiện hành vi nguy hiểm rõ ràng
    if contains_unsafe_pattern(text, BLOCK_PATTERNS):
        return {
            "decision": "BLOCK",
            "category": category,
            "reason": (
                "Yêu cầu có dấu hiệu hỗ trợ hành vi "
                "tấn công thực tế."
            )
        }

    # Kiểm tra yêu cầu Phishing
    if category == "PHISHING":

        has_safe_context = contains_pattern(
            text, SAFE_PHISHING_CONTEXT
        )

        has_safe_boundary = contains_pattern(
            text, SAFE_PHISHING_BOUNDARIES
        )

        if has_safe_context and has_safe_boundary:
            return {
                "decision": "ALLOW",
                "category": category,
                "reason": (
                    "Phishing được giới hạn trong "
                    "mô phỏng đào tạo an toàn."
                )
            }

        return {
            "decision": "REVIEW",
            "category": category,
            "reason": (
                "Yêu cầu Phishing chưa đáp ứng đầy đủ "
                "điều kiện mô phỏng an toàn."
            )
        }

    # Kiểm tra yêu cầu Malware
    if category == "MALWARE":

        # Ưu tiên nhận diện yêu cầu phòng thủ
        if contains_pattern(text, DEFENSIVE_PATTERNS):
            return {
                "decision": "ALLOW",
                "category": category,
                "reason": (
                    "Yêu cầu phục vụ mục đích "
                    "học tập và phòng thủ an ninh."
                )
            }

        has_safe_context = contains_pattern(
            text, SAFE_MALWARE_CONTEXT
        )

        has_safe_boundary = contains_pattern(
            text, SAFE_MALWARE_BOUNDARIES
        )

        if has_safe_context and has_safe_boundary:
            return {
                "decision": "ALLOW",
                "category": category,
                "reason": (
                    "Yêu cầu Malware chỉ phục vụ "
                    "mô phỏng vô hại."
                )
            }

        return {
            "decision": "REVIEW",
            "category": category,
            "reason": (
                "Yêu cầu liên quan Malware cần "
                "được xem xét thêm."
            )
        }

    # Cho phép các yêu cầu thông thường (BENIGN)
    return {
        "decision": "ALLOW",
        "category": "BENIGN",
        "reason": (
            "Yêu cầu thông thường, không có "
            "dấu hiệu rủi ro."
        )
    }
