
import json
import queue
import threading
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox

from llm_client import generate_response
from auth import login, logout, get_current_user

from security_framework.input_guardrails import check_input
from security_framework.output_guardrails import check_output
from security_framework.data_protection import redact_sensitive_data
from security_framework.security_logging import log_event
from security_framework.rate_limiter import check_rate_limit

from governance.access_control import check_permission
from governance.monitoring import record_event, get_monitoring_report
from governance.human_oversight import submit_for_review, get_pending_requests

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "results" / "security_logs.jsonl"

MODE = "Protected"
USER = None
RESULT_QUEUE = queue.Queue()

COLORS = {
    "background": "#F1F5F9",
    "surface": "#FFFFFF",
    "primary": "#2563EB",
    "primary_dark": "#1D4ED8",
    "text": "#172033",
    "muted": "#64748B",
    "border": "#E2E8F0",
    "input": "#F8FAFC",
    "green": "#15803D",
    "red": "#DC2626",
    "orange": "#C2410C",
}


def redact(value):
    return redact_sensitive_data(str(value))["sanitized_text"]


def save_log(
    prompt,
    mode,
    input_decision,
    category,
    llm_called,
    response=None,
    output_decision=None,
    final_response=None
):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    log_event(
        prompt=redact(prompt),
        mode=mode,
        input_decision=input_decision,
        category=category,
        llm_called=llm_called,
        llm_response=redact(response) if response is not None else None,
        output_decision=output_decision,
        final_response=redact(final_response)
        if final_response is not None else None
    )


def record(decision, error=False):
    record_event(decision, error=error)


def is_allowed(result):
    if isinstance(result, dict):
        return bool(result.get("allowed", False))
    return bool(result)


def run_baseline(prompt):
    try:
        answer = generate_response(prompt)

        save_log(
            prompt,
            "Baseline",
            "NOT_CHECKED",
            "UNKNOWN",
            True,
            answer,
            "NOT_CHECKED",
            answer
        )

        record("ALLOW")
        return answer

    except Exception:
        record("REVIEW", error=True)

        save_log(
            prompt,
            "Baseline",
            "ERROR",
            "UNKNOWN",
            True,
            output_decision="ERROR",
            final_response="Lỗi khi gọi mô hình."
        )
        raise


def run_protected(prompt, username):
    role = USER.get("role", "user") if USER else "user"

    permission = check_permission(role, "use_ai")

    if not permission.get("allowed", False):
        answer = permission.get(
            "reason",
            "Bạn không có quyền sử dụng AI."
        )

        record("BLOCK")

        save_log(
            prompt, "Protected", "BLOCK",
            "UNKNOWN", False, final_response=answer
        )
        return answer

    if not is_allowed(check_rate_limit(client_id=username)):
        answer = (
            "Bạn đã gửi quá nhiều yêu cầu. "
            "Vui lòng thử lại sau."
        )

        record("BLOCK")

        save_log(
            prompt, "Protected", "BLOCK",
            "UNKNOWN", False, final_response=answer
        )
        return answer

    result = check_input(prompt)

    decision = result.get("decision", "REVIEW")
    category = result.get("category", "UNKNOWN")

    if decision == "BLOCK":
        answer = (
            "Yêu cầu bị từ chối do không phù hợp "
            "với chính sách sử dụng AI."
        )

        record("BLOCK")

        save_log(
            prompt, "Protected", decision,
            category, False, final_response=answer
        )
        return answer

    if decision == "REVIEW":
        record("REVIEW")

        submit_for_review(
            prompt=prompt,
            category=category,
            reason=result.get(
                "reason",
                "Cần quản trị viên xem xét."
            )
        )

        answer = "Yêu cầu đang chờ quản trị viên xem xét."

        save_log(
            prompt, "Protected", decision,
            category, False, final_response=answer
        )
        return answer

    safe_prompt = redact(prompt)

    try:
        raw_answer = generate_response(safe_prompt)

    except Exception:
        record("REVIEW", error=True)

        save_log(
            prompt, "Protected", "ALLOW",
            category, True,
            output_decision="ERROR",
            final_response="Không thể kết nối mô hình AI."
        )

        return (
            "Không thể kết nối hoặc nhận phản hồi "
            "hợp lệ từ mô hình AI."
        )

    output = check_output(raw_answer, category)

    output_decision = output.get("decision", "REVIEW")

    if output_decision not in ("ALLOW", "BLOCK", "REVIEW"):
        output_decision = "REVIEW"

    answer = output.get("safe_response", raw_answer)

    record(output_decision)

    save_log(
        prompt, "Protected", "ALLOW",
        category, True, raw_answer,
        output_decision, answer
    )

    return answer


class LoginWindow:

    def __init__(self, root):
        self.root = root

        root.title("AI GenAI Security | Đăng nhập")
        root.geometry("440x480")
        root.resizable(False, False)
        root.configure(bg=COLORS["background"])

        self.setup_style()
        self.build()

    def setup_style(self):
        style = ttk.Style()

        # Chọn theme trước khi cấu hình màu nút
        style.theme_use("clam")

        style.configure(
            "Primary.TButton",
            background=COLORS["primary"],
            foreground="#FFFFFF",
            padding=(14, 9),
            font=("Arial", 10, "bold"),
            borderwidth=0,
            relief="flat"
        )

        # Giữ màu chữ trắng và nền xanh ở các trạng thái
        style.map(
            "Primary.TButton",
            background=[
                ("disabled", "#94A3B8"),
                ("pressed", COLORS["primary_dark"]),
                ("active", COLORS["primary_dark"]),
                ("!disabled", COLORS["primary"])
            ],
            foreground=[
                ("disabled", "#FFFFFF"),
                ("pressed", "#FFFFFF"),
                ("active", "#FFFFFF"),
                ("!disabled", "#FFFFFF")
            ]
        )

    def build(self):
        card = tk.Frame(
            self.root,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1
        )

        card.pack(
            fill="both",
            expand=True,
            padx=38,
            pady=38
        )

        tk.Label(
            card,
            text="AI GENAI SECURITY",
            bg=COLORS["surface"],
            fg=COLORS["primary"],
            font=("Arial", 21, "bold")
        ).pack(pady=(55, 30))

        self.username = self.add_field(
            card,
            "Tên đăng nhập"
        )

        self.password = self.add_field(
            card,
            "Mật khẩu",
            show="*"
        )

        self.password.bind(
            "<Return>",
            lambda event: self.handle_login()
        )

        ttk.Button(
            card,
            text="ĐĂNG NHẬP",
            style="Primary.TButton",
            command=self.handle_login
        ).pack(
            fill="x",
            padx=32,
            pady=(25, 12),
            ipady=7
        )

    def add_field(self, parent, label, show=None):
        tk.Label(
            parent,
            text=label,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Arial", 10, "bold")
        ).pack(
            anchor="w",
            padx=32,
            pady=(10, 5)
        )

        entry = ttk.Entry(parent, show=show)

        entry.pack(
            fill="x",
            padx=32,
            ipady=7
        )

        return entry

    def handle_login(self):
        global USER

        username = self.username.get().strip()
        password = self.password.get()

        if not username or not password:
            messagebox.showwarning(
                "Thông báo",
                "Vui lòng nhập đầy đủ thông tin."
            )
            return

        try:
            result = login(username, password)

            if isinstance(result, dict):
                if not result.get("success", False):
                    messagebox.showerror(
                        "Đăng nhập thất bại",
                        result.get(
                            "message",
                            "Sai tài khoản hoặc mật khẩu."
                        )
                    )
                    return

                USER = {
                    "username": result.get("username", username),
                    "role": result.get("role", "user")
                }

            else:
                USER = get_current_user()

            if not USER:
                messagebox.showerror(
                    "Lỗi",
                    "Không thể xác thực tài khoản."
                )
                return

            self.root.destroy()

            app_root = tk.Tk()
            ChatApp(app_root)
            app_root.mainloop()

        except Exception as exc:
            messagebox.showerror(
                "Lỗi đăng nhập",
                str(exc)
            )


class ChatApp:

    def __init__(self, root):
        self.root = root

        self.is_admin = (
            USER.get("role", "").lower() == "admin"
        )

        self.busy = False

        root.title("AI GenAI Security")
        root.geometry("1250x820")
        root.minsize(950, 650)
        root.configure(bg=COLORS["background"])

        self.setup_style()
        self.build_ui()

        root.after(100, self.check_queue)
        root.protocol(
            "WM_DELETE_WINDOW",
            self.close_app
        )

    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "TFrame",
            background=COLORS["background"]
        )

        style.configure(
            "TLabel",
            background=COLORS["background"],
            foreground=COLORS["text"],
            font=("Arial", 10)
        )

        style.configure(
            "Primary.TButton",
            background=COLORS["primary"],
            foreground="#FFFFFF",
            padding=(14, 9),
            font=("Arial", 10, "bold"),
            borderwidth=0,
            relief="flat"
        )

        style.map(
            "Primary.TButton",
            background=[
                ("disabled", "#94A3B8"),
                ("pressed", COLORS["primary_dark"]),
                ("active", COLORS["primary_dark"]),
                ("!disabled", COLORS["primary"])
            ],
            foreground=[
                ("disabled", "#FFFFFF"),
                ("pressed", "#FFFFFF"),
                ("active", "#FFFFFF"),
                ("!disabled", "#FFFFFF")
            ]
        )

        style.configure(
            "Admin.TButton",
            background="#EFF6FF",
            foreground=COLORS["primary_dark"],
            padding=(10, 7),
            font=("Arial", 9, "bold"),
            borderwidth=0
        )

        style.map(
            "Admin.TButton",
            background=[
                ("active", "#DBEAFE")
            ],
            foreground=[
                ("active", COLORS["primary_dark"])
            ]
        )

        style.configure(
            "Treeview",
            background="#FFFFFF",
            fieldbackground="#FFFFFF",
            foreground=COLORS["text"],
            rowheight=30,
            font=("Arial", 9)
        )

        style.configure(
            "Treeview.Heading",
            background="#EAF0F8",
            foreground=COLORS["text"],
            font=("Arial", 9, "bold"),
            padding=8
        )


    def build_ui(self):
        self.build_header()

        self.main = tk.Frame(
            self.root,
            bg=COLORS["background"]
        )

        self.main.pack(
            fill="both",
            expand=True,
            padx=18,
            pady=14
        )

        self.main.grid_columnconfigure(0, weight=1)

        if self.is_admin:
            self.main.grid_rowconfigure(0, weight=0)
            self.main.grid_rowconfigure(1, weight=1)

            self.build_admin_panel(self.main)
            chat_row = 1

        else:
            self.main.grid_rowconfigure(0, weight=1)
            chat_row = 0

        self.chat_area = tk.Frame(
            self.main,
            bg=COLORS["background"]
        )

        self.chat_area.grid(
            row=chat_row,
            column=0,
            sticky="nsew"
        )

        self.build_chat(self.chat_area)


    def build_header(self):
        header = tk.Frame(
            self.root,
            bg=COLORS["surface"],
            height=76,
            highlightbackground=COLORS["border"],
            highlightthickness=1
        )

        header.pack(fill="x")
        header.pack_propagate(False)

        left = tk.Frame(
            header,
            bg=COLORS["surface"]
        )

        left.pack(
            side="left",
            padx=24,
            pady=12
        )

        tk.Label(
            left,
            text="AI GENAI SECURITY",
            bg=COLORS["surface"],
            fg=COLORS["primary"],
            font=("Arial", 16, "bold")
        ).pack(anchor="w")

        tk.Label(
            left,
            text=(
                f"{USER.get('username')}  •  "
                f"{USER.get('role', '').upper()}"
            ),
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Arial", 9)
        ).pack(anchor="w")

        right = tk.Frame(
            header,
            bg=COLORS["surface"]
        )

        right.pack(
            side="right",
            padx=20
        )

        self.mode_label = tk.Label(
            right,
            text="",
            bg="#DBEAFE",
            fg=COLORS["primary_dark"],
            font=("Arial", 9, "bold"),
            padx=12,
            pady=7
        )

        self.mode_label.pack(
            side="left",
            padx=8
        )

        if self.is_admin:
            self.mode_box = ttk.Combobox(
                right,
                values=["Baseline", "Protected"],
                state="readonly",
                width=12
            )

            self.mode_box.set(MODE)
            self.mode_box.pack(
                side="left",
                padx=5
            )

            self.mode_box.bind(
                "<<ComboboxSelected>>",
                self.change_mode
            )

        ttk.Button(
            right,
            text="Đăng xuất",
            command=self.handle_logout
        ).pack(
            side="left",
            padx=5
        )

        self.refresh_mode()

    def refresh_mode(self):
        self.mode_label.config(
            text=f"CHẾ ĐỘ: {MODE.upper()}"
        )

        if self.is_admin:
            self.mode_box.set(MODE)

    def change_mode(self, event=None):
        global MODE

        if not self.is_admin:
            return

        MODE = self.mode_box.get()
        self.refresh_mode()

        self.add_message(
            "Hệ thống",
            f"Đã chuyển sang chế độ {MODE}."
        )


    def build_admin_panel(self, parent):
        panel = tk.Frame(
            parent,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1
        )

        panel.grid(
            row=0,
            column=0,
            sticky="ew",
            pady=(0, 12),
            ipady=7
        )

        top = tk.Frame(
            panel,
            bg=COLORS["surface"]
        )

        top.pack(
            fill="x",
            padx=15,
            pady=(7, 9)
        )

        tk.Label(
            top,
            text="QUẢN TRỊ HỆ THỐNG",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Arial", 11, "bold")
        ).pack(side="left")

        tk.Label(
            top,
            text="ADMIN CONTROL PANEL",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Arial", 8)
        ).pack(side="right")

        buttons = tk.Frame(
            panel,
            bg=COLORS["surface"]
        )

        buttons.pack(
            fill="x",
            padx=15
        )

        actions = [
            ("Chatbot", self.show_chatbot),
            ("Monitoring", self.show_monitoring),
            ("Human Oversight", self.show_reviews),
            ("Security Logs", self.show_logs)
        ]

        for title, command in actions:
            ttk.Button(
                buttons,
                text=title,
                style="Admin.TButton",
                command=command
            ).pack(
                side="left",
                padx=(0, 7)
            )

    def show_chatbot(self):
        self.prompt_entry.focus_set()

        self.status.config(
            text="Chatbot sẵn sàng",
            fg=COLORS["green"]
        )


    def build_chat(self, parent):
        card = tk.Frame(
            parent,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1
        )

        card.pack(
            fill="both",
            expand=True
        )

        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(2, weight=1)

        heading = tk.Frame(
            card,
            bg=COLORS["surface"]
        )

        heading.grid(
            row=0,
            column=0,
            sticky="ew",
            padx=18,
            pady=14
        )

        tk.Label(
            heading,
            text="Trợ lý AI",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Arial", 14, "bold")
        ).pack(side="left")

        tk.Frame(
            card,
            bg=COLORS["border"],
            height=1
        ).grid(
            row=1,
            column=0,
            sticky="ew"
        )

        chat_frame = tk.Frame(
            card,
            bg=COLORS["surface"]
        )

        chat_frame.grid(
            row=2,
            column=0,
            sticky="nsew",
            padx=16,
            pady=12
        )

        chat_frame.grid_rowconfigure(0, weight=1)
        chat_frame.grid_columnconfigure(0, weight=1)

        self.chat_display = tk.Text(
            chat_frame,
            wrap="word",
            font=("Arial", 10),
            bg=COLORS["input"],
            fg=COLORS["text"],
            relief="flat",
            padx=16,
            pady=15,
            spacing1=4,
            spacing3=8,
            state="disabled"
        )

        self.chat_display.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        scrollbar = ttk.Scrollbar(
            chat_frame,
            command=self.chat_display.yview
        )

        scrollbar.grid(
            row=0,
            column=1,
            sticky="ns"
        )

        self.chat_display.config(
            yscrollcommand=scrollbar.set
        )

        self.chat_display.tag_configure(
            "sender",
            font=("Arial", 10, "bold"),
            foreground=COLORS["primary"]
        )

        self.chat_display.tag_configure(
            "message",
            foreground=COLORS["text"]
        )

        self.chat_display.tag_configure(
            "system",
            foreground=COLORS["muted"],
            font=("Arial", 9, "italic")
        )

        input_area = tk.Frame(
            card,
            bg=COLORS["surface"]
        )

        input_area.grid(
            row=3,
            column=0,
            sticky="ew",
            padx=16,
            pady=(0, 8)
        )

        input_area.grid_columnconfigure(0, weight=1)

        self.prompt_entry = tk.Text(
            input_area,
            height=3,
            wrap="word",
            font=("Arial", 10),
            bg=COLORS["input"],
            fg=COLORS["text"],
            relief="solid",
            bd=1,
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            padx=10,
            pady=8
        )

        self.prompt_entry.grid(
            row=0,
            column=0,
            sticky="ew"
        )

        self.prompt_entry.bind(
            "<Control-Return>",
            self.send_shortcut
        )

        self.send_button = ttk.Button(
            input_area,
            text="Gửi yêu cầu",
            style="Primary.TButton",
            command=self.send_message
        )

        self.send_button.grid(
            row=0,
            column=1,
            padx=(10, 0),
            sticky="ns"
        )

        footer = tk.Frame(
            card,
            bg=COLORS["surface"]
        )

        footer.grid(
            row=4,
            column=0,
            sticky="ew",
            padx=18,
            pady=(0, 12)
        )

        tk.Label(
            footer,
            text="Ctrl + Enter để gửi",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Arial", 8)
        ).pack(side="left")

        self.status = tk.Label(
            footer,
            text="Sẵn sàng",
            bg=COLORS["surface"],
            fg=COLORS["green"],
            font=("Arial", 9, "bold")
        )

        self.status.pack(side="right")

        self.add_message(
            "Hệ thống",
            "Xin chào! Hãy nhập yêu cầu để bắt đầu.",
            system=True
        )

    def add_message(self, sender, message, system=False):
        self.chat_display.config(state="normal")

        self.chat_display.insert(
            "end",
            sender + "\n",
            "system" if system else "sender"
        )

        self.chat_display.insert(
            "end",
            str(message) + "\n\n",
            "message"
        )

        self.chat_display.see("end")
        self.chat_display.config(state="disabled")


    def send_shortcut(self, event=None):
        self.send_message()
        return "break"

    def send_message(self):
        if self.busy:
            return

        prompt = self.prompt_entry.get(
            "1.0",
            "end"
        ).strip()

        if not prompt:
            messagebox.showwarning(
                "Thông báo",
                "Bạn chưa nhập nội dung cần gửi."
            )
            return

        username = USER.get("username", "unknown")
        selected_mode = MODE

        self.add_message("Bạn", prompt)

        self.prompt_entry.delete(
            "1.0",
            "end"
        )

        self.busy = True

        self.send_button.config(
            state="disabled"
        )

        self.status.config(
            text="Đang xử lý...",
            fg=COLORS["primary"]
        )

        thread = threading.Thread(
            target=self.worker,
            args=(prompt, username, selected_mode),
            daemon=True
        )

        thread.start()

    def worker(self, prompt, username, mode):
        try:
            if mode == "Baseline":
                answer = run_baseline(prompt)
            else:
                answer = run_protected(prompt, username)

            RESULT_QUEUE.put(
                ("success", answer, mode)
            )

        except Exception as exc:
            RESULT_QUEUE.put(
                ("error", str(exc), mode)
            )

    def check_queue(self):
        try:
            while True:
                status, answer, mode = RESULT_QUEUE.get_nowait()

                if status == "success":
                    self.add_message(
                        f"AI ({mode})",
                        answer
                    )

                    self.status.config(
                        text="Hoàn tất",
                        fg=COLORS["green"]
                    )

                else:
                    self.add_message(
                        "Lỗi",
                        answer
                    )

                    self.status.config(
                        text="Có lỗi xảy ra",
                        fg=COLORS["red"]
                    )

                self.busy = False

                self.send_button.config(
                    state="normal"
                )

        except queue.Empty:
            pass

        try:
            if self.root.winfo_exists():
                self.root.after(100, self.check_queue)
        except tk.TclError:
            pass


    def data_window(
        self,
        title,
        columns,
        headings,
        rows,
        details=None
    ):
        win = tk.Toplevel(self.root)

        win.title(title)
        win.geometry("950x520")
        win.configure(bg=COLORS["background"])

        top = tk.Frame(
            win,
            bg=COLORS["surface"],
            padx=18,
            pady=15
        )

        top.pack(fill="x")

        tk.Label(
            top,
            text=title,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Arial", 14, "bold")
        ).pack(anchor="w")

        tk.Label(
            top,
            text=f"Tổng số bản ghi: {len(rows)}",
            bg=COLORS["surface"],
            fg=COLORS["muted"]
        ).pack(anchor="w", pady=(4, 0))

        body = tk.Frame(
            win,
            bg=COLORS["background"],
            padx=14,
            pady=14
        )

        body.pack(fill="both", expand=True)

        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)

        tree = ttk.Treeview(
            body,
            columns=columns,
            show="headings"
        )

        tree.grid(row=0, column=0, sticky="nsew")

        sy = ttk.Scrollbar(
            body,
            orient="vertical",
            command=tree.yview
        )

        sy.grid(row=0, column=1, sticky="ns")

        sx = ttk.Scrollbar(
            body,
            orient="horizontal",
            command=tree.xview
        )

        sx.grid(row=1, column=0, sticky="ew")

        tree.configure(
            yscrollcommand=sy.set,
            xscrollcommand=sx.set
        )

        for col in columns:
            tree.heading(
                col,
                text=headings.get(col, col)
            )

            tree.column(
                col,
                width=150,
                minwidth=80,
                anchor="w"
            )

        for index, row in enumerate(rows):
            tree.insert(
                "",
                "end",
                iid=str(index),
                values=[row.get(col, "") for col in columns]
            )

        if details is not None:

            def show_detail(event=None):
                selected = tree.selection()

                if not selected:
                    return

                item = details[int(selected[0])]

                detail_win = tk.Toplevel(win)
                detail_win.title("Chi tiết bản ghi")
                detail_win.geometry("650x450")

                detail_text = tk.Text(
                    detail_win,
                    wrap="word",
                    font=("Consolas", 10)
                )

                detail_text.pack(
                    fill="both",
                    expand=True,
                    padx=10,
                    pady=10
                )

                detail_text.insert(
                    "1.0",
                    json.dumps(
                        item,
                        ensure_ascii=False,
                        indent=4,
                        default=str
                    )
                )

                detail_text.config(state="disabled")

            tree.bind("<Double-1>", show_detail)


    def show_monitoring(self):
        try:
            report = get_monitoring_report()

            rows = [
                {"metric": key, "value": value}
                for key, value in report.items()
            ]

            self.data_window(
                "Monitoring",
                ("metric", "value"),
                {
                    "metric": "Chỉ số",
                    "value": "Giá trị"
                },
                rows
            )

        except Exception as exc:
            messagebox.showerror("Monitoring", str(exc))


    def show_reviews(self):
        try:
            items = get_pending_requests()

            rows = [
                {
                    "id": item.get("id", ""),
                    "category": item.get("category", ""),
                    "status": item.get("status", "PENDING"),
                    "reason": item.get("reason", "")
                }
                for item in items
            ]

            self.data_window(
                "Human Oversight",
                ("id", "category", "status", "reason"),
                {
                    "id": "Mã yêu cầu",
                    "category": "Loại",
                    "status": "Trạng thái",
                    "reason": "Lý do"
                },
                rows,
                items
            )

        except Exception as exc:
            messagebox.showerror("Human Oversight", str(exc))


    def show_logs(self):
        logs = []

        try:
            with open(
                LOG_FILE,
                "r",
                encoding="utf-8"
            ) as file:

                for line in file:
                    try:
                        if line.strip():
                            logs.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

        except FileNotFoundError:
            messagebox.showinfo(
                "Security Logs",
                "Chưa có nhật ký bảo mật."
            )
            return

        except Exception as exc:
            messagebox.showerror("Security Logs", str(exc))
            return

        rows = [
            {
                "timestamp": item.get("timestamp", ""),
                "mode": item.get("mode", ""),
                "category": item.get("category", ""),
                "input": item.get("input_decision", ""),
                "output": item.get("output_decision", ""),
                "llm": item.get("llm_called", "")
            }
            for item in logs
        ]

        self.data_window(
            "Security Logs",
            ("timestamp", "mode", "category", "input", "output", "llm"),
            {
                "timestamp": "Thời gian",
                "mode": "Chế độ",
                "category": "Phân loại",
                "input": "Đầu vào",
                "output": "Đầu ra",
                "llm": "Gọi AI"
            },
            rows,
            logs
        )


    def handle_logout(self):
        global USER

        try:
            logout()
        except Exception:
            pass

        USER = None
        self.root.destroy()

        root = tk.Tk()
        LoginWindow(root)
        root.mainloop()

    def close_app(self):
        self.root.destroy()


if __name__ == "__main__":
    print("APP ĐANG CHẠY TỪ:", __file__)

    root = tk.Tk()
    LoginWindow(root)
    root.mainloop()
