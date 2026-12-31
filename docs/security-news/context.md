# 誤一致の再発防止 / Preventing false matches
SGLang の説明文にある through を依存名として照合し、4件を候補にした。原因は見出しの全単語と依存名の積集合を取り、製品の位置・配布元・版を確認しなかったこと。勧告の対象を優先し、候補と該当性を区別する。test_context で一般語、配布元違い、境界版を確認。
The prior title tokenizer matched the preposition through to four unrelated inventories. Reviewed coordinates now take precedence. Regression coverage includes prose, mismatched ecosystems and fixed boundaries.
