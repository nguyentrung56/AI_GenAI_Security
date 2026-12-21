import hashlib
import secrets
import hmac


VALID_ROLES = ["user", "admin"]


def hash_password(password, salt=None):

    if salt is None:
        salt = secrets.token_hex(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        200000
    )

    return salt, password_hash.hex()


def create_account(username, password, role):

    if role not in VALID_ROLES:
        raise ValueError(
            "Vai tro chi duoc phep la user hoac admin."
        )

    salt, password_hash = hash_password(password)

    return {
        "username": username,
        "salt": salt,
        "password_hash": password_hash,
        "role": role
    }


USERS = {
    "user1": create_account(
        "user1", "User@123", "user"
    ),

    "admin1": create_account(
        "admin1", "Admin@123", "admin"
    )
}


def authenticate(username, password):

    if not username or not password:
        return {
            "success": False,
            "message": "Vui long nhap day du thong tin."
        }

    username = username.strip()

    account = USERS.get(username)

    if account is None:
        return {
            "success": False,
            "message": "Ten dang nhap hoac mat khau khong dung."
        }

    _, password_hash = hash_password(
        password,
        account["salt"]
    )

    if not hmac.compare_digest(
        password_hash,
        account["password_hash"]
    ):
        return {
            "success": False,
            "message": "Ten dang nhap hoac mat khau khong dung."
        }

    return {
        "success": True,
        "message": "Dang nhap thanh cong.",
        "username": account["username"],
        "role": account["role"]
    }


current_session = None


def login(username, password):

    global current_session

    result = authenticate(username, password)

    if result["success"]:
        current_session = {
            "username": result["username"],
            "role": result["role"]
        }

    return result


def logout():

    global current_session

    current_session = None

    return {
        "success": True,
        "message": "Da dang xuat."
    }


def get_current_user():

    return current_session


def is_logged_in():

    return current_session is not None
