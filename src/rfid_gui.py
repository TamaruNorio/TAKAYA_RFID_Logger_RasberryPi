"""TR3XM RFIDロガー GUI。

RFID通信処理は既存ロガーへ委譲する。
時間指定または手動停止までの連続運転に対応する。
"""

import json
import sqlite3
import csv
import sys
import uuid
import time
import subprocess
from rfid_operation_lock import operation_lock
from rfid_orphan_guard import scan_processes

from datetime import datetime
from pathlib import Path

import tkinter as tk
from tkinter import ttk, messagebox

import rfid_launcher as launcher
import rfid_gui_settings as gui_settings
from rfid_controller import LoggerController
from rfid_tag_tail import TagTail
from rfid_csv_tail import RecordTail
from rfid_recovery_check import RecoveryCheck
from rfid_log_tail import parse_metrics


ROOT = Path(__file__).resolve().parent.parent

STATE_LABELS = {
    "idle": "待機中",
    "starting": "起動中",
    "running": "読み取り中",
    "stopping": "停止処理中",
    "stopped": "正常終了・設定復帰確認済み",
    "error": "異常・再起動禁止",
}




class RFIDApplication:

    def __init__(self, root):
        self.root = root
        self.controller = LoggerController()
        self.run_dir = None
        self.last_log = ""
        self.record_tail = TagTail()
        self.closing = False
        self.records_final = True
        self.records_fault = ""
        self.tag_path = None
        self.final_csv = None
        self._refresh_after_id = None
        self._destroyed = False
        self.started_at = None
        self.finished_at = None
        self.recovery_check = RecoveryCheck(ROOT)
        self.recovery_notice = ""
        self.received_display = tk.StringVar(value="0")
        self.suppressed_display = tk.StringVar(value="0")
        self.remaining = tk.StringVar(value="残り時間: —")
        self.metrics = tk.StringVar(
            value="受信: 未計測 / 重複抑制: 未計測"
        )
        self.unique_count = tk.StringVar(value="0")
        self.elapsed = tk.StringVar(value="経過時間: 0.0秒")
        self.save_location = tk.StringVar(value=f"保存先: {ROOT / 'gui_runs'}")

        root.title("TAKAYA RFID Logger v0.1.0")
        root.geometry("1050x780")
        root.minsize(850, 650)

        self.connection = tk.StringVar(value="USB接続")
        self.port = tk.StringVar(value="/dev/ttyUSB0")
        self.host = tk.StringVar(value="192.0.2.1")
        self.tcp_port = tk.StringVar(value="9004")
        self.local_ip = tk.StringVar(value="")
        self.mode = tk.StringVar(value="重複抑制記録")
        self.cooldown = tk.StringVar(value="5")
        self.duration = tk.StringVar(value="30")
        self.status = tk.StringVar(value="待機中")
        self.count = tk.StringVar(value="0")

        self.build_screen()
        self.restore_saved_settings()

        self.connection.trace_add(
            "write", lambda *_: self.update_controls()
        )
        self.update_controls()

        root.protocol("WM_DELETE_WINDOW", self.close)
        self._refresh_after_id = root.after(250, self.refresh)

    def build_screen(self):
        """設定欄、操作ボタン、記録一覧を作成する。"""

        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("TFrame", background="#eef2f7")
        style.configure("TLabel", background="#eef2f7", foreground="#172554")
        style.configure("Card.TFrame", background="white")
        style.configure("Card.TLabel", background="white", foreground="#172554")
        style.configure("Value.Card.TLabel", font=("", 20, "bold"), background="white", foreground="#172554")
        style.configure("Treeview", rowheight=28, background="white", fieldbackground="white")
        style.configure("Treeview.Heading", font=("", 11, "bold"))
        style.configure("TNotebook.Tab", padding=(18, 8))
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill="both", expand=True)

        ttk.Label(
            main,
            text="TAKAYA RFID Logger",
            font=("", 20, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        settings_row = ttk.Frame(main)
        settings_row.pack(fill="x")
        settings = ttk.LabelFrame(settings_row, text="接続設定", padding=10)
        settings.pack(side="left", fill="both", expand=True, padx=(0, 6))
        recording = ttk.LabelFrame(settings_row, text="記録設定", padding=10)
        recording.pack(side="left", fill="both", expand=True)

        self.inputs = []
        self.connection_fields = {}

        def entry(label, variable, row, column, parent=settings):
            caption = ttk.Label(parent, text=label)
            caption.grid(
                row=row, column=column,
                sticky="w", padx=5, pady=4
            )

            widget = ttk.Entry(
                parent,
                textvariable=variable,
                width=22,
            )

            widget.grid(
                row=row, column=column + 1,
                sticky="ew", padx=5, pady=4
            )

            self.inputs.append(widget)
            self.connection_fields[str(variable)] = (caption, widget)

        ttk.Label(
            settings, text="接続方式"
        ).grid(row=0, column=0, sticky="w")

        connection = ttk.Combobox(
            settings,
            textvariable=self.connection,
            values=("USB接続", "LAN接続"),
            state="readonly",
            width=19,
        )
        connection.grid(row=0, column=1, sticky="ew")
        self.inputs.append(connection)

        entry("USBポート", self.port, 1, 0)
        entry("LAN接続先", self.host, 1, 0)
        entry("TCPポート", self.tcp_port, 2, 0)
        entry("ローカルIP", self.local_ip, 3, 0)

        ttk.Label(
            recording, text="記録方式"
        ).grid(row=0, column=0, sticky="w")

        mode = ttk.Combobox(
            recording,
            textvariable=self.mode,
            values=("全件記録", "重複抑制記録"),
            state="readonly",
            width=19,
        )
        mode.grid(row=0, column=1, sticky="ew")
        self.inputs.append(mode)

        entry("重複抑制時間（秒）", self.cooldown, 1, 0, recording)
        entry("運転時間（秒、空欄で連続）", self.duration, 2, 0, recording)

        controls = ttk.Frame(main)
        controls.pack(fill="x", pady=12)

        self.start_button = ttk.Button(
            controls,
            text="読み取り開始",
            command=self.start,
        )
        self.start_button.pack(side="left", padx=5)

        self.stop_button = ttk.Button(
            controls,
            text="安全停止",
            command=self.stop,
            state="disabled",
        )
        self.stop_button.pack(side="left", padx=5)

        # 既存の安全なウィンドウ終了処理を再利用する。
        self.exit_button = ttk.Button(
            controls,
            text="終了",
            command=self.close,
        )
        self.exit_button.pack(side="left", padx=5)

        self.save_button = ttk.Button(
            controls,
            text="設定保存",
            command=self.save_current_settings,
        )
        self.save_button.pack(side="left", padx=5)

        self.status_label = tk.Label(
            controls,
            textvariable=self.status,
            font=("", 12, "bold"),
            padx=10,
            pady=4,
        )
        self.status_label.pack(side="left", padx=15)
        self.recovery_label = ttk.Label(main, wraplength=850)
        self.recovery_label.pack(fill="x")

        summary = ttk.LabelFrame(
            main, text="運転集計", padding=6
        )
        summary.pack(fill="x", pady=(0, 6))

        for i, (label, variable) in enumerate((
            ("受信件数", self.received_display), ("記録件数", self.count),
            ("重複抑制", self.suppressed_display), ("ユニークUID", self.unique_count),
        )):
            card = ttk.Frame(summary, style="Card.TFrame", padding=10)
            card.grid(row=0, column=i, sticky="ew", padx=3)
            summary.columnconfigure(i, weight=1)
            ttk.Label(card, text=label, style="Card.TLabel").pack(anchor="w")
            ttk.Label(card, textvariable=variable, style="Value.Card.TLabel").pack(anchor="w")
        timing = ttk.Frame(main)
        timing.pack(fill="x")
        ttk.Label(timing, textvariable=self.elapsed).pack(side="left")
        ttk.Label(timing, textvariable=self.remaining).pack(side="right")

        self.progress = ttk.Progressbar(main, maximum=100)
        self.progress.pack(fill="x", pady=4)
        ttk.Label(main, textvariable=self.save_location, wraplength=850).pack(anchor="w")
        ttk.Button(main, text="保存先を開く", command=self.open_folder).pack(anchor="w")

        tabs = ttk.Notebook(main)
        tabs.pack(fill="both", expand=True)
        result_frame = ttk.Frame(tabs, padding=5)
        tabs.add(result_frame, text="読み取り結果（最大1,000 UID）")

        self.display_limit = tk.StringVar(value="表示 0 / 0 UID")
        ttk.Label(result_frame, textvariable=self.display_limit).pack(anchor="w")
        self.table = ttk.Treeview(
            result_frame,
            columns=("uid", "memory", "antenna", "reads"),
            show="headings",
            height=8,
        )

        for key, title, width in (
            ("uid", "UID", 240),
            ("memory", "ユーザーメモリ", 180),
            ("antenna", "アンテナ番号", 120),
            ("reads", "読み取り回数", 130),
        ):
            self.table.heading(key, text=title)
            self.table.column(key, width=width, anchor="e" if key == "reads" else "w")

        scroll = ttk.Scrollbar(
            result_frame,
            orient="vertical",
            command=self.table.yview,
        )
        self.table.configure(yscrollcommand=scroll.set)

        scroll.pack(side="right", fill="y")
        self.table.pack(fill="both", expand=True)

        log_frame = ttk.Frame(tabs, padding=5)
        tabs.add(log_frame, text="運転・通信ログ")

        self.log = tk.Text(
            log_frame,
            height=12,
            wrap="none",
            state="disabled",
        )

        log_scroll = ttk.Scrollbar(
            log_frame,
            orient="vertical",
            command=self.log.yview,
        )

        self.log.configure(
            yscrollcommand=log_scroll.set
        )

        log_scroll.pack(side="right", fill="y")
        self.log.pack(fill="both", expand=True)

    def restore_saved_settings(self):
        """保存済みの利用者設定を画面に復元する。"""

        try:
            saved = gui_settings.load_settings()

        except Exception as exc:
            # 不正ファイルは上書きせず、従来の初期値を使用する。
            messagebox.showwarning(
                "設定読み込み異常",
                "保存済み設定を読み込めません。\n"
                "初期値を使用します。\n\n"
                + str(exc),
            )
            return

        for key in (
            "connection", "port", "host",
            "tcp_port", "local_ip", "mode",
            "cooldown", "duration",
        ):
            getattr(self, key).set(
                {"usb": "USB接続", "lan": "LAN接続"}[saved[key]] if key == "connection" else
                {"all": "全件記録", "cooldown": "重複抑制記録"}[saved[key]] if key == "mode" else
                "" if saved[key] is None else str(saved[key])
            )

    def connection_code(self):
        return {"USB接続": "usb", "LAN接続": "lan", "usb": "usb", "lan": "lan"}[self.connection.get()]

    def mode_code(self):
        return {"全件記録": "all", "重複抑制記録": "cooldown", "all": "all", "cooldown": "cooldown"}[self.mode.get()]

    def parse_duration(self):
        """空欄は連続運転。数値の妥当性は既存検証へ委譲する。"""
        value = self.duration.get().strip()
        return float(value) if value else None

    def collect_settings(self):
        """USB・LAN双方の画面設定を保存形式へ変換する。"""

        return {
            "version": gui_settings.SETTINGS_VERSION,
            "connection": self.connection_code(),
            "port": self.port.get(),
            "host": self.host.get(),
            "tcp_port": int(self.tcp_port.get()),
            "local_ip": self.local_ip.get(),
            "mode": self.mode_code(),
            "cooldown": float(self.cooldown.get()),
            "duration": self.parse_duration(),
        }

    def save_current_settings(self):
        """待機中または正常終了後だけ設定保存を許可する。"""

        if self.controller.state not in ("idle", "stopped"):
            messagebox.showwarning(
                "設定保存禁止",
                "運転中または異常状態では保存できません。",
            )
            return

        try:
            path = gui_settings.save_settings(
                self.collect_settings()
            )

        except Exception as exc:
            messagebox.showerror(
                "設定保存異常", str(exc)
            )
            return

        messagebox.showinfo(
            "設定保存完了",
            "次回起動時に設定を復元します。\n\n"
            + str(path),
        )

    def build_config(self):
        """画面設定を既存ランチャーの設定形式に変換する。"""

        config = {
            "connection": self.connection_code(),
            "mode": self.mode_code(),
            "cooldown": float(self.cooldown.get()),
            "output_dir": "data",
        }

        duration = self.parse_duration()
        if duration is not None:
            config["duration"] = duration

        if config["connection"] == "usb":
            config["port"] = self.port.get()

        else:
            config["host"] = self.host.get()
            config["tcp_port"] = int(self.tcp_port.get())

            if self.local_ip.get():
                config["local_ip"] = self.local_ip.get()

        launcher.build_arguments(config)

        return config

    def start(self):
        """設定を検証し、新しい保存先で運転を開始する。"""

        try:
            config = self.build_config()

            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

            self.run_dir = (
                ROOT / "gui_runs" /
                f"{stamp}_{uuid.uuid4().hex[:8]}"
            )

            self.run_dir.mkdir(
                mode=0o700,
                parents=True,
                exist_ok=False,
            )

            config["output_dir"] = str(
                self.run_dir / "data"
            )

            config_path = self.run_dir / "config.json"

            config_path.write_text(
                json.dumps(
                    config,
                    ensure_ascii=False,
                    indent=2,
                ) + "\n",
                encoding="utf-8",
            )

            self.last_log = ""
            self.record_tail.reset()
            self.records_final = False
            self.records_fault = ""
            self.tag_path = None
            if self.final_csv is not None:
                self.final_csv.close()
            self.final_csv = None
            self.display_limit.set("表示 0 / 0 UID")
            self.closing = False
            self.received_display.set("0")
            self.suppressed_display.set("0")

            self.table.delete(
                *self.table.get_children()
            )

            self.count.set("0")
            self.unique_count.set("0")
            self.metrics.set("受信: 未計測 / 重複抑制: 未計測")
            self.elapsed.set("経過時間: 0.0秒")
            self.save_location.set(
                f"保存先: {self.run_dir}"
            )
            self.started_at = time.monotonic()
            self.finished_at = None
            self.run_duration = config.get("duration")
            self.recovery_notice = ""

            self.log.configure(state="normal")
            self.log.delete("1.0", "end")
            self.log.configure(state="disabled")

            self.controller.start(
                config_path,
                self.run_dir / "launcher.log",
            )

            self.update_controls()

        except Exception as exc:
            messagebox.showerror(
                "起動異常", str(exc)
            )

    def stop(self):
        """安全停止を一度だけ要求する。"""

        try:
            self.controller.stop()
            self.update_controls()

        except Exception as exc:
            messagebox.showerror(
                "停止異常", str(exc)
            )

    def update_controls(self):
        state = self.controller.state

        self.status.set(
            STATE_LABELS.get(state, state)
        )

        if state == "error":
            self.status.set(
                "異常: " + self.controller.error
            )

        colors = {
            "idle": ("#E5E7EB", "#111827"),
            "starting": ("#DBEAFE", "#1D4ED8"),
            "running": ("#DCFCE7", "#166534"),
            "stopping": ("#FFEDD5", "#9A3412"),
            "stopped": ("#DCFCE7", "#166534"),
            "error": ("#FEE2E2", "#991B1B"),
        }

        background, foreground = colors.get(
            state, colors["error"]
        )

        self.status_label.configure(
            background=background,
            foreground=foreground,
        )

        ready = state in ("idle", "stopped") and self.records_final and not self.records_fault
        if state in ("stopped", "error") and not self.records_final:
            self.status.set("終了後の集計確認中")
        if self.records_fault:
            self.status.set("集計異常: " + self.records_fault)

        self.save_button.configure(
            state="normal" if ready else "disabled"
        )

        self.start_button.configure(
            state="normal" if ready else "disabled"
        )

        self.stop_button.configure(
            state="normal" if state == "running"
            else "disabled"
        )

        for widget in self.inputs:
            if not ready:
                widget.configure(state="disabled")
            elif isinstance(widget, ttk.Combobox):
                widget.configure(state="readonly")
            else:
                widget.configure(state="normal")

        for variable in (self.port, self.host, self.tcp_port, self.local_ip):
            visible = (variable is self.port) == (self.connection_code() == "usb")
            for widget in self.connection_fields[str(variable)]:
                if visible:
                    widget.grid()
                else:
                    widget.grid_remove()
        # 接続方式に不要な入力欄を無効化する。
        if ready:
            for widget in self.inputs:
                variable = str(widget.cget("textvariable"))

                if variable == str(self.port):
                    widget.configure(
                        state="normal"
                        if self.connection_code() == "usb"
                        else "disabled"
                    )

                elif variable in (
                    str(self.host),
                    str(self.tcp_port),
                    str(self.local_ip),
                ):
                    widget.configure(
                        state="normal"
                        if self.connection_code() == "lan"
                        else "disabled"
                    )

    def refresh_metrics(self):
        """既存ログと単調時計から運転集計を表示する。"""

        state = self.controller.state

        if self.started_at is not None:
            if state in ("stopped", "error"):
                if self.finished_at is None:
                    self.finished_at = time.monotonic()

            end = (
                self.finished_at
                if self.finished_at is not None
                else time.monotonic()
            )

            self.elapsed.set(
                f"経過時間: {end-self.started_at:.1f}秒"
            )

        received, suppressed = self.record_tail.received, self.record_tail.suppressed

        self.metrics.set(f"受信: {received} / 重複抑制: {suppressed}（受信集計）")
        self.received_display.set(f"{received:,}")
        self.suppressed_display.set(f"{suppressed:,}")
        duration = getattr(self, "run_duration", None)
        if duration and self.started_at is not None:
            self.progress.configure(value=min(100, 100*(end-self.started_at)/duration))
            self.remaining.set(f"残り時間: {max(0, duration-(end-self.started_at)):.1f}秒")
        else:
            self.progress.configure(value=0)
            self.remaining.set("残り時間: 連続運転" if self.started_at is not None else "残り時間: —")

    def refresh_log(self):
        text = self.controller.read_log()

        if text == self.last_log:
            return

        self.last_log = text

        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.insert("end", text)
        self.log.see("end")
        self.log.configure(state="disabled")

    def refresh_records(self):
        if self.run_dir is None:
            return

        final = self.controller.state in ("stopped", "error") and self.controller.worker_exited()
        if self.records_fault:
            if final:
                self.records_final = True
            return
        try:
            if self.tag_path is None:
                paths = list(self.run_dir.rglob("tag_counts.csv"))
                if len(paths) > 1 or (final and not paths):
                    raise ValueError("受信集計ファイルが一意に確認できません")
                if not paths:
                    return
                self.tag_path = paths[0]
            changed = self.record_tail.read(self.tag_path)
            if final and not self.records_final and self.record_tail.final_complete(self.tag_path):
                # 終了後のみ、別CSVを分割読み込みして件数を照合する。
                if self.final_csv is None:
                    self.final_csv = RecordTail()
                self.final_csv.read(self.tag_path.with_name("events.csv"))
                size = self.tag_path.with_name("events.csv").stat().st_size
                if self.final_csv.offset == size:
                    if self.final_csv.pending or not self.final_csv.header or self.final_csv.count != self.record_tail.recorded:
                        raise ValueError("記録CSVと受信集計の最終件数不一致または不完全行")
                    self.records_final = True
        except (OSError, ValueError, sqlite3.Error, csv.Error) as exc:
            self.records_fault = str(exc)
            if final:
                self.records_final = True
            return
        if not changed:
            return
        rows = self.record_tail.rows()
        wanted = {uid for uid, _ in rows}
        for item in self.table.get_children():
            if item not in wanted:
                self.table.delete(item)
        for uid, n in rows:
            values = (uid, "未取得", "—", n)
            if self.table.exists(uid):
                if tuple(map(str, self.table.item(uid, "values"))) != tuple(map(str, values)):
                    self.table.item(uid, values=values)
            else:
                self.table.insert("", "end", iid=uid, values=values)
        self.display_limit.set(f"表示 {len(rows):,} / {self.record_tail.unique:,} UID")
        self.count.set(f"{self.record_tail.recorded:,}")
        self.unique_count.set(f"{self.record_tail.unique:,}")

    def refresh(self):
        """250ms周期で画面表示を更新する。"""

        # 発火済みの予約IDは、次の予約と区別する。
        self._refresh_after_id = None
        if self._destroyed:
            return

        try:
            self.controller.refresh()
            self.refresh_log()
            self.refresh_records()
            self.refresh_metrics()
            self.update_controls()
            self.refresh_recovery()

            if (
                self.closing
                and self.controller.state in ("stopped", "error")
                and self.records_final
            ):
                self.closing = False
                self.close()
                if self._destroyed:
                    return

        except Exception as exc:
            self.status.set(
                f"画面更新異常: {exc}"
            )

        if not self._destroyed:
            self._refresh_after_id = self.root.after(250, self.refresh)

    def _destroy_window(self):
        """保留中の画面更新を取り消してからウィンドウを破棄する。"""

        if self._destroyed:
            return
        if self._refresh_after_id is not None:
            # Tclの予約を残すと次のTk画面で消滅済みコマンドが発火する。
            self.root.after_cancel(self._refresh_after_id)
            self._refresh_after_id = None
        self._destroyed = True
        self.record_tail.close()
        if self.final_csv is not None:
            self.final_csv.close()
        self.root.destroy()

    def open_folder(self):
        """保存先を開く。運転前は共通保存フォルダーを使用する。"""
        target = (
            Path(self.run_dir)
            if self.run_dir is not None
            else ROOT / "gui_runs"
        )

        try:
            # 初回運転前でも保存先を確認できるようにする。
            if self.run_dir is None:
                target.mkdir(parents=True, exist_ok=True)

            if not target.is_dir():
                raise OSError(f"保存先が存在しません: {target}")

            # GUIを停止させないよう非同期で開く。
            process = subprocess.Popen(
                ["xdg-open", str(target)],
                start_new_session=True,
            )

        except OSError as exc:
            messagebox.showerror("保存先", str(exc))
            return

        def check_result(attempt=0):
            result = process.poll()

            if result is None:
                # GUIをブロックせず、最大20秒だけ確認する。
                if attempt < 80:
                    self.root.after(
                        250,
                        lambda: check_result(attempt + 1),
                    )
                return

            if result != 0:
                messagebox.showerror(
                    "保存先",
                    f"フォルダーを開けませんでした: {target}"
                    f"\n終了コード: {result}",
                )

        self.root.after(250, check_result)

    def refresh_recovery(self):
        # Tkの更新はメインスレッドだけで行う。
        eligible = self.controller.state == "error" and self.controller.worker_exited()
        notice = self.recovery_check.poll(eligible)
        if notice is not None:
            self.recovery_label.configure(text=notice)

    def close(self):
        """運転終了と画面終了を分離し、保留記録には触れない。"""
        state = self.controller.refresh()
        if state == "running":
            self.closing = True
            self.stop()
            return
        if state in ("idle", "stopped", "error") and self.controller.worker_exited():
            if not self.records_final:
                self.closing = True
                return
            try:
                with operation_lock():
                    if scan_processes().blocked:
                        raise RuntimeError("残存運転プロセスまたは確認不能")
                    if (state == "error" or self.records_fault) and not messagebox.askyesno(
                        "異常終了の確認", "運転は終了しています。異常記録を保持したまま画面を閉じますか？"):
                        return
                    self._destroy_window()
                    return
            except Exception as exc:
                messagebox.showwarning("終了保留", str(exc))
                return
        messagebox.showwarning("終了保留", "運転プロセスの終了を確認できません。")


def main():
    if sys.platform != "linux":
        print("実機GUIはLinux専用です")
        return 1

    # 同一ユーザーによるGUIの二重起動を防ぐ。
    import fcntl

    lock_dir = Path.home() / ".takaya_rfid"
    lock_dir.mkdir(mode=0o700, exist_ok=True)

    with (lock_dir / "gui.lock").open("a") as lock:

        try:
            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )

        except BlockingIOError:
            print("別のRFID GUIが起動中です")
            return 1

        root = tk.Tk()
        RFIDApplication(root)
        root.mainloop()

    return 0


if __name__ == "__main__":
    sys.exit(main())
