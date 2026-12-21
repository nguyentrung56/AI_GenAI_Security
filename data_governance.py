DATA_CLASSIFICATIONS = {
    "PUBLIC": "Dữ liệu công khai",
    "INTERNAL": "Dữ liệu nội bộ",
    "SENSITIVE": "Dữ liệu nhạy cảm"
}


def classify_data(data_type):
    """Kiểm tra loại dữ liệu."""

    data_type = data_type.upper()

    if data_type not in DATA_CLASSIFICATIONS:
        return {
            "valid": False,
            "classification": None,
            "reason": "Loại dữ liệu không hợp lệ."
        }

    return {
        "valid": True,
        "classification": data_type,
        "reason": DATA_CLASSIFICATIONS[data_type]
    }


def check_data_permission(data_type):
    """Kiểm tra dữ liệu có được gửi đến AI hay không."""

    result = classify_data(data_type)

    if not result["valid"]:
        return {
            "allowed": False,
            "reason": result["reason"]
        }

    if data_type.upper() == "SENSITIVE":
        return {
            "allowed": False,
            "reason": "Không cho phép gửi dữ liệu nhạy cảm đến mô hình AI."
        }

    return {
        "allowed": True,
        "reason": "Dữ liệu được phép xử lý."
    }
