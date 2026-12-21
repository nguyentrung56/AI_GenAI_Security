review_queue = []


def submit_for_review(prompt, category, reason):
    """Đưa yêu cầu vào danh sách chờ xem xét."""

    request = {
        "id": len(review_queue) + 1,
        "prompt": prompt,
        "category": category,
        "reason": reason,
        "status": "PENDING",
        "reviewer_decision": None,
        "reviewer_reason": None
    }

    review_queue.append(request)

    return request


def review_request(request_id, decision, reviewer_reason=""):
    """Ghi nhận quyết định của người xem xét."""

    if decision not in ["APPROVE", "REJECT"]:
        return {
            "success": False,
            "reason": "Quyết định không hợp lệ."
        }

    for request in review_queue:
        if request["id"] == request_id:

            if request["status"] != "PENDING":
                return {
                    "success": False,
                    "reason": "Yêu cầu đã được xem xét."
                }

            request["status"] = decision
            request["reviewer_decision"] = decision
            request["reviewer_reason"] = reviewer_reason

            return {
                "success": True,
                "request": request
            }

    return {
        "success": False,
        "reason": "Không tìm thấy yêu cầu."
    }


def get_pending_requests():
    """Lấy danh sách yêu cầu đang chờ xem xét."""

    return [
        request.copy()
        for request in review_queue
        if request["status"] == "PENDING"
    ]


def reset_review_queue():
    """Xóa dữ liệu kiểm thử."""

    review_queue.clear()
