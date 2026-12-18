# TR3XM-SU01 Raspberry Pi RFID Logger

Raspberry Pi 5 と TAKAYA TR3XM-SU01 を USB 仮想シリアル接続し、Inventory2 による UID・タグ枚数の定期取得と CSV／通信ログ保存を行うためのプロジェクトです。

## 対象環境（2026-12-18 調査結果）

- Raspberry Pi 5 Model B Rev 1.0
- Debian GNU/Linux 12 (bookworm), aarch64
- Python 3.11.2 / pySerial 3.5
- USB デバイス: FTDI 0403:6015, FT231X
- Linux の認識先: `/dev/ttyUSB0`
- USB デバイス固定識別用の `/dev/serial/by-id/` は実機で確認済み
- リーダライタ: TR3XM-SU01 / ROM 1.05 3MLT00
- Windows 側の通信条件: COM7, 19200 bps
- 予定する読取周期: 1秒（送信開始時刻基準、処理重複なし）

## 開発の段階

1. USB認識・使用中プロセスの読み取り専用確認
2. ROM読取・Inventory2コマンドおよび応答仕様の文書照合
3. フレーム解析の机上テスト
4. Inventory2単発実機試験
5. 1秒周期読取とCSV・通信ログ
6. エラー試験・長時間試験・初心者向け手順書

**開発状況（2026-12-18）:** 診断スクリプトにて、ROM・設定読み取り、Inventory2（0/1/2枚）、1秒周期、タグ増減、CSV・通信ログ保存、USB切断検出と再実行による復旧を実機で確認しました。完成版アプリは未実装・未評価です。

## 安全方針

- ROM/通信条件を調査し、設定値を推測しない。
- RF出力、周波数、EEPROM、動作モード、アンチコリジョンモードの設定変更を自動実行しない。
- タグ書き込み、アンテナ切替、ブザー制御を追加しない。
- 既存のRaspberry Pi上のWebhook/MQTTサービスに影響を与えない。
- GitHubに実運用IP、顧客データ、UIDの実測ログ、秘密情報を登録しない。
- `main` は直接変更せず、作業ブランチとPRで変更を管理する。

## 次工程

[実装仕様と診断試験結果](docs/implementation_spec.md) に基づき、完成版Pythonコードの実装、机上テスト、完成版による実機評価、初心者向け手順書を作成します。現時点で製品としての合格やメーカー正式サポートを意味しません。
