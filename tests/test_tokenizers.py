from lasr.tokenizers import CallableTokenizer, CharacterHeuristicTokenizer


def test_character_tokenizer_is_explicitly_approximate():
    tokenizer = CharacterHeuristicTokenizer()
    assert tokenizer.exact is False
    assert tokenizer.count("12345678") == 2


def test_callable_tokenizer_is_exact_and_validates_output():
    tokenizer = CallableTokenizer("fake-provider", lambda text: len(text.split()))
    assert tokenizer.exact is True
    assert tokenizer.count("one two three") == 3
