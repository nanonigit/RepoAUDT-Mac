# Source scanner requirements

- Add practical Python quality and secret-detection checks to a standard repository scan.
- Report tool name, rule, file and line. Never retain raw secret values from the new tools.
- Keep built-in analysis available if a tool is missing or cannot complete.
- Report coverage and update both README languages.

- 全30件を再検査し、出力読取失敗・時間超過・容量超過を未検出として数えない。

- 埋め込みPNG由来のGyazo/TLy誤検知を集約し、未確認候補と区別する。

- Privacy検出の文書IDを識別し、認証用途・曖昧な候補は残す。
