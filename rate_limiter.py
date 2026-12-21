import time
from collections import defaultdict, deque


# Cấu hình mặc định
MAX_REQUESTS = 5
WINDOW_SECONDS = 60

# Lưu thời điểm gửi yêu cầu của từng người dùng
request_history = defaultdict(deque)


def check_rate_limit(
    client_id="default",
    max_requests=MAX_REQUESTS,
    window_seconds=WINDOW_SECONDS
):
    """
    Kiểm tra giới hạn tần suất yêu cầu.

    Returns:
        allowed: Có được phép tiếp tục hay không.
        remaining: Số lượt còn lại.
        retry_after: Thời gian cần chờ nếu bị giới hạn.
    """

    current_time = time.monotonic()

    history = request_history[client_id]

    # Loại bỏ các yêu cầu đã nằm ngoài cửa sổ thời gian
    while (
        history
        and current_time - history[0] >= window_seconds
    ):
        history.popleft()

    # Kiểm tra giới hạn
    if len(history) >= max_requests:

        retry_after = window_seconds - (
            current_time - history[0]
        )

        return {
            "allowed": False,
            "remaining": 0,
            "retry_after": round(retry_after, 2),
            "reason": "Đã vượt quá giới hạn yêu cầu."
        }

    # Ghi nhận yêu cầu mới
    history.append(current_time)

    return {
        "allowed": True,
        "remaining": max_requests - len(history),
        "retry_after": 0,
        "reason": "Yêu cầu được chấp nhận."
    }


def reset_rate_limit(client_id=None):
    """
    Xóa lịch sử yêu cầu.

    Dùng để kiểm thử hoặc đặt lại phiên làm việc.
    """

    if client_id is None:
        request_history.clear()
    else:
        request_history.pop(client_id, None)
