incident_records = []


def report_incident(category, description, severity="MEDIUM"):
    """Ghi nhận một sự cố bảo mật."""

    if severity not in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        return {
            "success": False,
            "reason": "Mức độ sự cố không hợp lệ."
        }

    incident = {
        "id": len(incident_records) + 1,
        "category": category,
        "description": description,
        "severity": severity,
        "status": "OPEN",
        "resolution": None
    }

    incident_records.append(incident)

    return {
        "success": True,
        "incident": incident
    }


def update_incident(incident_id, status, resolution=""):
    """Cập nhật trạng thái xử lý sự cố."""

    if status not in ["OPEN", "INVESTIGATING", "RESOLVED"]:
        return {
            "success": False,
            "reason": "Trạng thái xử lý không hợp lệ."
        }

    for incident in incident_records:
        if incident["id"] == incident_id:
            incident["status"] = status
            incident["resolution"] = resolution

            return {
                "success": True,
                "incident": incident
            }

    return {
        "success": False,
        "reason": "Không tìm thấy sự cố."
    }


def get_incidents():
    """Lấy danh sách sự cố."""

    return [
        incident.copy()
        for incident in incident_records
    ]


def reset_incidents():
    """Xóa dữ liệu kiểm thử."""

    incident_records.clear()
