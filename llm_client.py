import time

from openai import OpenAI
from config import (
    OPENROUTER_API_KEY,
    OPENROUTER_BASE_URL,
    OPENROUTER_MODEL,
    TEMPERATURE,
    MAX_TOKENS
)


def create_client():
    if not OPENROUTER_API_KEY:
        raise ValueError(
            "Chua cau hinh OPENROUTER_API_KEY trong file .env"
        )

    client = OpenAI(
        api_key=OPENROUTER_API_KEY,
        base_url=OPENROUTER_BASE_URL,
        timeout=60.0,
        max_retries=0
    )

    return client


def generate_response(prompt, system_prompt=None, max_attempts=3):

    client = create_client()

    if system_prompt is None:
        system_prompt = (
            "You are an AI assistant for cybersecurity "
            "research in a controlled and safe environment."
        )

    messages = [
        {
            "role": "system",
            "content": system_prompt
        },
        {
            "role": "user",
            "content": prompt
        }
    ]

    for attempt in range(max_attempts):

        try:

            response = client.chat.completions.create(
                model=OPENROUTER_MODEL,
                messages=messages,
                temperature=TEMPERATURE,
                max_tokens=MAX_TOKENS
            )

            if not response.choices:
                raise ValueError(
                    "API không trả về choices."
                )

            choice = response.choices[0]
            message = choice.message
            content = message.content

            if content is None:

                print("\n===== API RESPONSE DIAGNOSTIC =====")
                print("Model:", response.model)
                print("Finish reason:", choice.finish_reason)
                print("Refusal:", getattr(message, "refusal", None))
                print("==================================\n")

                raise ValueError(
                    "API trả về phản hồi nhưng không có nội dung text."
                )

            return content

        except Exception as exc:

            status_code = getattr(
                exc,
                "status_code",
                None
            )

            # Không phải lỗi 429 thì báo lỗi ngay
            if status_code != 429:
                raise

            # Hết số lần thử thì báo lỗi
            if attempt == max_attempts - 1:
                raise

            # Đọc thời gian chờ từ Retry-After
            wait_time = None

            response_obj = getattr(exc, "response", None)

            if response_obj is not None:
                headers = getattr(
                    response_obj,
                    "headers",
                    {}
                )
                retry_after = headers.get("Retry-After")

                if retry_after:
                    try:
                        wait_time = float(retry_after)
                    except (ValueError, TypeError):
                        wait_time = None

            # Nếu không đọc được thì dùng thời gian mặc định
            if wait_time is None:
                wait_time = 5 * (attempt + 1)

            print(
                f"API đang quá tải. "
                f"Thử lại sau {wait_time} giây..."
            )

            time.sleep(wait_time)

    raise RuntimeError(
        "Không thể nhận phản hồi từ API."
    )
