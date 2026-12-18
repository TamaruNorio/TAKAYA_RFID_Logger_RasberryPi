# AGENTS.md

この公開リポジトリはTR3XM-SU01＋Raspberry Piの初心者向けRFIDロガー開発用です。設計・レビューはChatGPT、実装・机上試験はCodex、実機操作と最終判断は利用者が行います。

## 必須
- 実装の根拠は docs/implementation_spec.md。診断スクリプトの実機結果と完成版の実機結果を区別する。
- mainを直接変更しない。最新mainから作業ブランチを作成。git status --shortを最初に確認し、既存変更があれば停止。
- 読み取り専用。設定、EEPROM、FLASH、送信出力、周波数、アンテナ、ブザー、RFタグ書き込み、ROM判定ガード緩和、自動モード変更を禁止。
- モード・ROMが仕様外ならInventory2を送らない。USB切断時は停止。異常を正常0枚として保存しない。
- 利用者のIP、個別USB ID、実測UID、認証情報、実測ログ、CSVは登録しない。合成データをテストに使う。
- 日本語コメントで関数の役割、引数、戻り値、処理の理由を説明する。標準ライブラリとpySerialを優先。
- 既存のRaspberry Piサービス、OS、設定を変更しない。実機に接続できない場合は机上試験のみと明記する。
- 終了時にテスト結果、git diff、git diff --check、git status --short、未評価項目を報告。ユーザーのレビュー前に無断mergeしない。
