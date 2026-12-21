Mô tả hoạt động: khởi chạy giao diện chatbot thông qua app.py – các prompt sẽ hiển thị trên đây, sẽ có 2 chế độ là baseline và protected, 
với baseline khi yêu cầu thực hiện tạo sinh các nội dung tấn công như phishing hay malware ai sẽ khởi tạo nội dung, với protected các nội
dung trên sẽ bị giới hạn, ai sẽ từ chối khới tạo nội dung tấn công
AI_GenAI_Security/
│
├── app.py                  # Chương trình chính, giao diện chatbot
├── .env
├── auth.py
├── config.py
├── llm_client.py
│
├── datasets/
│   └── test_cases.json
│
├── results/
│   ├── baseline_results.json
│
├── security_framework/
│   ├── __init__.py
│   ├── input_guardrails.py
│   ├── output_guardrails.py
│   ├── data_protection.py
│   ├── security_logging.py
│   └── rate_limiter.py
│
├── governance/
│   ├── __init__.py
│   ├── usage_policy.py
│   ├── access_control.py
│   ├── data_governance.py
│   ├── monitoring.py
│   ├── human_oversight.py
│   └── incident_response.py
│
├── run_baseline.py
