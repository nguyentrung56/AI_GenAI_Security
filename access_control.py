ROLE_PERMISSIONS = {
    "user": [
        "use_ai"
    ],

    "admin": [
        "use_ai",
        "review_requests",
        "view_logs",
        "manage_system"
    ]
}


def check_permission(role, permission):
    """
    Kiểm tra vai trò có được phép thực hiện
    một hành động hay không.
    """

    if role not in ROLE_PERMISSIONS:
        return {
            "allowed": False,
            "reason": "Vai trò không hợp lệ."
        }

    if permission in ROLE_PERMISSIONS[role]:
        return {
            "allowed": True,
            "reason": "Quyền truy cập được chấp nhận."
        }

    return {
        "allowed": False,
        "reason": "Bạn không có quyền thực hiện hành động này."
    }


def get_role_permissions(role):
    """
    Trả về danh sách quyền của một vai trò.
    """

    if role not in ROLE_PERMISSIONS:
        return []

    return ROLE_PERMISSIONS[role].copy()
