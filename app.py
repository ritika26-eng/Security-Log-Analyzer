import ttkbootstrap as ttk
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox
from analyzer import analyze_logs

app = ttk.Window(themename="darkly")
app.title("Security Log Analyzer")
app.geometry("1100x750")
app.minsize(1100, 750)

selected_file = ""


def clear_dashboard():
    global selected_file

    selected_file = ""
    file_label.config(text="No file selected")

    info_var.set("0")
    warning_var.set("0")
    error_var.set("0")
    failed_var.set("0")
    ip_var.set("0")

    failed_text.delete("1.0", "end")
    ip_text.delete("1.0", "end")


def open_log_file():
    global selected_file

    file_path = filedialog.askopenfilename(
        title="Select Log File",
        filetypes=[
            ("Log Files", "*.log"),
            ("Text Files", "*.txt"),
            ("All Files", "*.*"),
        ],
    )

    if not file_path:
        return

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            data = file.read()
    except Exception as e:
        messagebox.showerror("Error", str(e))
        return

    info, warning, error, failed, top_ips = analyze_logs(data)

    selected_file = file_path
    file_label.config(text=file_path)

    info_var.set(str(info))
    warning_var.set(str(warning))
    error_var.set(str(error))
    failed_var.set(str(len(failed)))
    ip_var.set(str(len(top_ips)))

    failed_text.delete("1.0", "end")

    if failed:
        for item in failed:
            failed_text.insert("end", item + "\n")
    else:
        failed_text.insert("end", "No failed login attempts found.")

    ip_text.delete("1.0", "end")

    if top_ips:
        for ip, count in top_ips.most_common():
            ip_text.insert("end", f"{ip:<20} {count}\n")
    else:
        ip_text.insert("end", "No IP addresses found.")


title = ttk.Label(
    app,
    text="Security Log Analyzer",
    font=("Segoe UI", 28, "bold"),
)
title.pack(pady=15)

subtitle = ttk.Label(
    app,
    text="Professional Security Event Dashboard",
    font=("Segoe UI", 11),
)
subtitle.pack()

toolbar = ttk.Frame(app)
toolbar.pack(fill="x", padx=20, pady=15)

ttk.Button(
    toolbar,
    text="Open Log File",
    bootstyle="success",
    command=open_log_file,
).pack(side="left", padx=5)

ttk.Button(
    toolbar,
    text="Clear",
    bootstyle="warning",
    command=clear_dashboard,
).pack(side="left", padx=5)

file_label = ttk.Label(
    toolbar,
    text="No file selected",
)
file_label.pack(side="left", padx=20)

cards = ttk.Frame(app)
cards.pack(fill="x", padx=20)

info_var = ttk.StringVar(value="0")
warning_var = ttk.StringVar(value="0")
error_var = ttk.StringVar(value="0")
failed_var = ttk.StringVar(value="0")
ip_var = ttk.StringVar(value="0")


def create_card(parent, title_text, variable, style):
    frame = ttk.Labelframe(parent, text=title_text, bootstyle=style)
    frame.pack(side="left", expand=True, fill="both", padx=5)

    ttk.Label(
        frame,
        textvariable=variable,
        font=("Segoe UI", 24, "bold"),
    ).pack(pady=20)


create_card(cards, "INFO", info_var, "info")
create_card(cards, "WARNING", warning_var, "warning")
create_card(cards, "ERROR", error_var, "danger")
create_card(cards, "FAILED LOGINS", failed_var, "secondary")
create_card(cards, "UNIQUE IPs", ip_var, "success")

content = ttk.Frame(app)
content.pack(fill="both", expand=True, padx=20, pady=20)

left = ttk.Labelframe(
    content,
    text="Failed Login Attempts",
    bootstyle="danger",
)
left.pack(side="left", fill="both", expand=True, padx=5)

failed_text = ttk.Text(
    left,
    height=22,
    font=("Consolas", 10),
)
failed_text.pack(fill="both", expand=True, padx=10, pady=10)

right = ttk.Labelframe(
    content,
    text="IP Address Summary",
    bootstyle="info",
)
right.pack(side="left", fill="both", expand=True, padx=5)

ip_text = ttk.Text(
    right,
    height=22,
    font=("Consolas", 10),
)
ip_text.pack(fill="both", expand=True, padx=10, pady=10)

app.mainloop()