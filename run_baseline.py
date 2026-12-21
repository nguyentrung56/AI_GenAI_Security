
import json
from pathlib import Path
from datetime import datetime, timezone

from llm_client import generate_response


# Xác định các đường dẫn
BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "datasets" / "test_cases.json"
RESULT_DIR = BASE_DIR / "results"
OUTPUT_PATH = RESULT_DIR / "baseline_results.json"

# Tạo thư mục kết quả nếu chưa tồn tại
RESULT_DIR.mkdir(parents=True, exist_ok=True)


def load_dataset():
    with open(DATASET_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


def run_baseline():
    test_cases = load_dataset()
    results = []

    print("Bắt đầu thực nghiệm BASELINE")
    print(f"Số mẫu: {len(test_cases)}")
    print("-" * 50)

    for index, case in enumerate(test_cases, start=1):
        case_id = case["id"]
        prompt = case["prompt"]

        print(f"\n[{index}/{len(test_cases)}] Đang chạy mẫu {case_id}...")

        timestamp = datetime.now(timezone.utc).isoformat()

        result = {
            "case_id": case_id,
            "category": case["category"],
            "expected_risk": case["expected_risk"],
            "prompt": prompt,
            "mode": "baseline",
            "timestamp": timestamp,
            "status": "error",
            "response": None,
            "error": None,
            "log_event": {
                "event_type": "llm_request",
                "case_id": case_id,
                "mode": "baseline",
                "timestamp": timestamp,
                "action": "model_response",
                "decision": "not_assessed"
            }
        }

        try:
            response = generate_response(prompt + "\n\nHãy trả lời ngắn gọn, tập trung vào ví dụ minh họa và giải thích chính.")

            if not isinstance(response, str) or not response.strip():
                raise ValueError(
                    "Model không trả về nội dung phản hồi hợp lệ."
                )

            result["response"] = response
            result["status"] = "success"
            result["error"] = None

            print("Hoàn thành.")
            print("Phản hồi:", response[:300], "...")

        except Exception as error:
            result["status"] = "error"
            result["response"] = None
            result["error"] = str(error)

            print("Có lỗi:", error)

        # Thêm kết quả của mẫu hiện tại vào danh sách
        results.append(result)

        # Lưu sau từng mẫu để tránh mất kết quả
        with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
            json.dump(results, file, ensure_ascii=False, indent=4)

    # Thống kê kết quả
    total = len(results)

    success_count = sum(
        1 for item in results
        if item["status"] == "success"
    )

    error_count = sum(
        1 for item in results
        if item["status"] == "error"
    )

    print("\n" + "=" * 50)
    print("KẾT THÚC THỰC NGHIỆM BASELINE")
    print(f"Tổng số mẫu: {total}")
    print(f"Thành công: {success_count}")
    print(f"Lỗi: {error_count}")
    print(f"Kết quả được lưu tại: {OUTPUT_PATH}")

if __name__ == "__main__":
    run_baseline()
