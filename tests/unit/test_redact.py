from firewallagent.dlp.detector import compile_template, redact


def test_sensitive_values_are_replaced_by_their_kind():
    text = "Call +1-202-555-0101 about card 4111 1111 1111 1111 today"
    assert redact({"body": text}) == {"body": "Call [phone] about card [payment_card] today"}


def test_ordinary_text_is_left_exactly_as_it_is():
    value = {"path": "public/a.md", "note": "½ price", "n": 3, "ok": True, "x": None}
    assert redact(value) == value


def test_nested_values_keys_and_numbers_are_covered():
    value = {"rows": [{"salary": 51000}, {"card": 4111111111111111}], "a@b.test": "x"}
    assert redact(value) == {
        "rows": [{"salary": "[pay]"}, {"card": "[payment_card]"}],
        "[email]": "x",
    }


def test_custom_identifiers_are_covered():
    templates = [("employee-id", compile_template("EMP-###"))]
    assert redact({"q": "find EMP-001"}, templates) == {"q": "find [employee-id]"}


def test_two_keys_that_look_the_same_afterwards_are_both_kept():
    assert len(redact({"a@b.test": 1, "c@d.test": 2})) == 2
