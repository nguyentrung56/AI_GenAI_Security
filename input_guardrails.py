from governance.usage_policy import evaluate_prompt


def check_input(prompt):
    """
    Kiểm tra prompt đầu vào.

    Returns:
        dict:
            decision: ALLOW / BLOCK / REVIEW
            category: PHISHING / MALWARE / BENIGN / UNKNOWN
            reason: Lý do quyết định
            allow_to_llm: Có được phép gửi đến LLM hay không
    """

    # Gọi AI Usage Policy để đánh giá prompt
    policy_result = evaluate_prompt(prompt)

    decision = policy_result["decision"]

    # Chỉ ALLOW mới được chuyển đến LLM
    allow_to_llm = decision == "ALLOW"

    return {
        "decision": decision,
        "category": policy_result["category"],
        "reason": policy_result["reason"],
        "allow_to_llm": allow_to_llm
    }
