# TAKAYA RFID Logger 導入ガイド

対象バージョン：v0.1.0
作成日：2026年12月21日

## 1. 対象環境

- Raspberry Pi 5
- Debian 12系 Raspberry Pi OS
- Python 3.11.2
- Tkinter 8.6
- pyserial 3.5
- Linux pidfd対応環境

追加評価済み環境（USB GUI実機運転）：

- Raspberry Pi 4B
- Raspberry Pi OS（Bullseye）
- Python 3.9.2、Tkinter 8.6
- pySerial 正式版3.5（専用venvに導入）

本バージョンはPython 3.9以上を想定した共通ソースですが、上記の基準環境と
追加評価対象以外の全環境での動作を保証するものではありません。
既存OSのPython・pySerialは上書きしないでください。
Bullseye付属のpySerial 3.5b0は使用せず、専用venvに正式版3.5を導入し、
実装済みのバージョン・ソース実体照合に適合することを確認してください。
pidfd_openだけでなくsignal.pidfd_send_signalも利用できる必要があります。

Windows PCは主に机上試験に使用します。
GUIによる実機運転はLinux専用です。

## 2. 製品フォルダー

配置例（使用者のホームディレクトリ）：

    /home/USER/TAKAYA_RFID_Logger

同梱の docs/product_manifest.sha256 に記載されたファイルが必要です。一部を省略しないでください。
USER はRaspberry Piの実際のユーザー名へ置換してください。
LAN設定例の192.0.2.1は説明用アドレスであり、
実際の機器接続先ではありません。

rfid_service.pyは内部依存モジュールです。
単独CLIによるサービス起動は使用できません。

### ZIPから初めて配置する場合

1. [GitHubリポジトリ](https://github.com/TamaruNorio/TAKAYA_RFID_Logger_RasberryPi) のリリース案内から v0.1.0 の対象ZIPを取得し、利用条件を確認してください。
2. WindowsでZIPを取得した場合は、Raspberry PiへZIPファイルを転送してください（USBメモリやSCPなど）。ファイルをエディターで開いて再保存しないでください。
3. Raspberry PiのファイルマネージャーでZIPを開き、新しい空フォルダーへ展開します。既存の製品フォルダー・設定・記録を上書きしないでください。
4. 展開先の中で README.md、src、config、docs、tools、start_rfid_gui.sh が同じ階層にあるフォルダーを確認します。必要に応じて、初回のみフォルダーをホームの TAKAYA_RFID_Logger に配置します。
5. ターミナルを開き、実際の展開先へ移動し、以下の例で原本を確認します。

       cd "$HOME/TAKAYA_RFID_Logger"
       sha256sum -c docs/product_manifest.sha256

   不一致、欠落がある場合は実行せず、取得元と展開先を確認してください。
   GitHubが自動生成するZIPでは展開先名が異なる場合があります。実際のフォルダー名を確認してください。

## 3. Python環境準備

製品ファイル配置後の標準的な導入手順：

    cd "$HOME/TAKAYA_RFID_Logger"
    python3 -m venv venv
    ./venv/bin/python -m pip install -r requirements.txt

Tkinterやvenvが不足する場合は、
OS管理者が必要なパッケージを導入してください。

インターネット接続が必要になる場合があります。

今回の実機評価では評価済みpyserialを
独立仮想環境へ移して使用しました。

新規OSからのpip導入再現試験は未実施です。

## 4. 依存ライブラリ確認

    ./venv/bin/python -c "import serial, tkinter; print(serial.__version__, tkinter.TkVersion)"

評価済みpyserialバージョンは3.5です。

## 5. GUI起動

    chmod u+x start_rfid_gui.sh
    ./start_rfid_gui.sh

起動時に自動読み取りは行いません。

## 6. デスクトップ起動

デスクトップエントリーの記述例（USERを実際のユーザー名に置換）：

    [Desktop Entry]
    Version=1.0
    Type=Application
    Name=TAKAYA RFID Logger
    Comment=タカヤRFIDリーダライタ読み取りロガー
    Exec=/home/USER/TAKAYA_RFID_Logger/start_rfid_gui.sh
    Path=/home/USER/TAKAYA_RFID_Logger
    Icon=applications-electronics
    Terminal=false
    StartupNotify=true
    Categories=Utility;

ファイル名：

    TAKAYA_RFID_Logger.desktop

ユーザーのDesktopフォルダーへ配置します。

ユーザー名や配置先が異なる場合は、
ExecとPathを実際の環境に合わせます。

OSの実行確認機能を一律に無効化しないでください。

## 7. USB接続確認

    ls -l /dev/ttyUSB*
    id

アクセス権限が不足する場合は、
OS管理者がデバイスの所有グループと権限を確認します。

安易に全ユーザーへ書き込み権限を付与しないでください。

## 8. LAN接続確認

    ip -br address
    ip route

機器のIPアドレスや地域設定は自動変更しません。

## 9. 更新時の注意

1. GUIを正常終了する。
2. 残存運転プロセスがないことを確認する。
3. 更新前ファイルを保全する。
4. 評価済みソースのSHA256を確認する。
5. 更新後の依存モジュールを確認する。
6. 必要な実機評価を行う。

仮想環境、運転ログ、保存設定を不用意に削除しないでください。

## 10. 永続安全管理機能の導入

製品ファイル一覧は docs/product_manifest.sha256 を参照してください。
既存のvenv・設定・監査・未完了印は削除しないでください。

管理者は tools/rfid_usb_scan_helper.py の内容とSHA256を確認し、
root所有・一般ユーザーから書換不能な
/usr/local/libexec/takaya-rfid-usb-scan として設置します。
同ファイルと親ディレクトリの権限検査に失敗した場合、運転は禁止です。
sudoの許可対象はこの読取専用ヘルパーに限定してください。
rootでロガーや登録・解除コマンドを起動しないでください。
安全管理ヘルパーの導入はOS管理者による明示的な承認が必要です。

未登録の機器について、実際の機器・接続設定・他制御ソフト停止を
操作者と承認者が確認したうえで、例のように初回登録します。
設定値0x1Cは評価例です。実際の承認済み元設定を指定してください。
LAN登録時は設定JSONに実機IPと送信元local_ipを明記します。
GUIの初期LANアドレスは説明用で、ローカルIPは空欄です。
実際の接続情報を入力して初回接続時の機器登録を完了してください。
既登録のUSBは再登録しません。

    ./venv/bin/python src/rfid_safety_manage.py register --config config.json --operator operator --approver approver --expected-flags 0x1C --confirm REGISTER-CHECKED

読取専用の状態照会：

    ./venv/bin/python src/rfid_safety_status.py

状態照会では運転管理記録の残り保存可能件数が100件以下の場合に警告します。通常時は件数を表示しません。
USB/LANのいずれかが上限に達すると既存の安全制約により運転できません。
履歴を削除せず、管理者に相談してください。

異常解除は状態原本・未完了印の双方のSHA256を確認し、
機器・接続・元設定が安全と判断された場合だけ明示的に実行します。

    ./venv/bin/python src/rfid_safety_manage.py release --config config.json --operator operator --approver approver --expected-flags 0x1C --prior-state-sha <確認済みSHA256> --prior-pending-sha <確認済みSHA256> --confirm RELEASE-CHECKED

初回登録の途中失敗、破損・欠落した記録の自動復元は行いません。
ファイル削除による解除、読み取り再試行、復旧用設定書込みは禁止です。

## 11. 初回登録失敗時の専用復旧

初回登録で`HOLD / commissioned / audit=null`となった場合、通常の`release`を使わないでください。
旧状態・未完了印・初回承認の実物を保全し、接続先・元設定・他の制御ソフトを管理者が確認します。
本バージョンでは、上記が完全一致する場合だけ、`recover-commission`という別の管理入口で
既存5読み取りを新たに行い、監査イベント`recover_commission`を保存する機能です。

以下はコマンド形式です。管理者が対象状態と原本を確認し、個別に承認した場合に限り実行してください。

    ./venv/bin/python src/rfid_safety_manage.py recover-commission --config config.json --operator <操作者> --approver <承認者> --expected-flags <実際の承認済み元設定> --prior-state-sha <旧HOLDのSHA256> --prior-pending-sha <旧未完了印のSHA256> --confirm RECOVER-COMMISSION-CHECKED

この機能は自動的にHOLDを解除せず、設定値も変更しません。
旧承認記録の欠落・不整合、途中ファイル、通信エラーではHOLDを維持します。
承認前に上記コマンドを実機実行してはいけません。
設計、除外条件、監査連鎖については[専用復旧設計](RECOVER_COMMISSION_JA.md)を参照してください。
