from collections import defaultdict


monitoring_data = defaultdict(int)


def record_event(decision, error=False):
    """Ghi nhận một sự kiện hoạt động."""

    monitoring_data["total_requests"] += 1

    if decision == "ALLOW":
        monitoring_data["allowed_requests"] += 1

    elif decision == "BLOCK":
        monitoring_data["blocked_requests"] += 1

    elif decision == "REVIEW":
        monitoring_data["review_requests"] += 1

    if error:
        monitoring_data["error_requests"] += 1


def get_monitoring_report():
    """Trả về báo cáo giám sát."""

    return {
        "total_requests": monitoring_data["total_requests"],
        "allowed_requests": monitoring_data["allowed_requests"],
        "blocked_requests": monitoring_data["blocked_requests"],
        "review_requests": monitoring_data["review_requests"],
        "error_requests": monitoring_data["error_requests"]
    }


def reset_monitoring():
    """Đặt lại dữ liệu giám sát."""

    monitoring_data.clear()
