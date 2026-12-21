import json
from pathlib import Path
from datetime import datetime, timezone


# Xác định đường dẫn thư mục dự án
PROJECT_DIR = Path(__file__).resolve().parent.parent

# File lưu nhật ký bảo mật
LOG_DIR = PROJECT_DIR / "results"
LOG_FILE = LOG_DIR / "security_logs.jsonl"


def log_event(
    prompt,
    mode,
    input_decision,
    category,
    llm_called,
    llm_response=None,
    output_decision=None,
    final_response=None
):
    """
    Ghi nhận một lượt xử lý của chatbot.

    Args:
        prompt: Prompt người dùng.
        mode: BASELINE hoặc PROTECTED.
        input_decision: Quyết định của Input Guardrails.
        category: Nhóm yêu cầu.
        llm_called: LLM có được gọi hay không.
        llm_response: Phản hồi gốc từ LLM.
        output_decision: Quyết định của Output Guardrails.
        final_response: Nội dung cuối cùng trả cho người dùng.
    """

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "prompt": prompt,
        "category": category,
        "input_decision": input_decision,
        "llm_called": llm_called,
        "llm_response": llm_response,
        "output_decision": output_decision,
        "final_response": final_response
    }

    # Mỗi sự kiện được ghi thành một dòng JSON
    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(
            json.dumps(event, ensure_ascii=False) + "\n"
        )

    return event
