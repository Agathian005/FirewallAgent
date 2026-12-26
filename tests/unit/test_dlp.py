import pytest

from firewallagent.dlp.detector import compile_template, scan


def kinds(text, templates=()):
    return {name: count for name, count in scan(text, templates).counts.items()}


@pytest.mark.parametrize(
    "text,kind",
    [
        ("write to asha@atlas.example today", "email"),
        ("call +1-202-555-0101", "phone"),
        ("call (202) 555-0101", "phone"),
        ("call +91 98765 43210", "phone"),
        ("card 4111 1111 1111 1111", "payment_card"),
        ("account GB82 WEST 1234 5698 7654 32", "iban"),
        ("ssn 219-09-9999", "us_ssn"),
        ("aadhaar 2341 2341 2346", "aadhaar"),
        ("pan ABCPE1234F", "india_pan"),
        ('"salary": "51000.00"', "pay"),
        ("Salary = $51,000", "pay"),
        ("key AKIAIOSFODNN7EXAMPLE", "secret"),
        ("-----BEGIN RSA PRIVATE KEY-----", "secret"),
    ],
)
def test_finds(text, kind):
    assert kinds(text) == {kind: 1}


@pytest.mark.parametrize(
    "text",
    [
        "Atlas plans a route in under 200 milliseconds.",
        "The price is 4999.00 and the sku is ATL-001.",
        "Meeting on 2026-12-25 at 16:26:29.",
        "card 4111 1111 1111 1112",  # wrong check digit
        "aadhaar 2341 2341 2341",  # wrong check digit
        "ssn 000-12-3456",  # never issued
        "Salary reviews happen in May.",
        "version 10.20.30.40",
    ],
)
def test_does_not_report(text):
    assert kinds(text) == {}


def test_counts_different_values_once_each():
    assert kinds("a@x.test b@x.test a@x.test") == {"email": 2}


def test_looks_past_invisible_and_full_width_characters():
    assert kinds("card 4111\u200b 1111 1111 1111") == {"payment_card": 1}
    assert kinds("\uff14\uff11\uff11\uff11 1111 1111 1111") == {"payment_card": 1}


def test_custom_identifier_template():
    templates = [("employee-id", compile_template("EMP-###"))]
    assert kinds("EMP-001 and EMP-002 but not TEMP-0031", templates) == {"employee-id": 2}


@pytest.mark.parametrize("template", ["###", "", "---", "a" * 101])
def test_a_template_must_be_specific_enough(template):
    with pytest.raises(ValueError):
        compile_template(template)


def test_the_result_never_contains_the_values():
    assert "4111" not in repr(scan("card 4111 1111 1111 1111", ()))


def test_severity_grows_with_kind_and_amount():
    def severity(text):
        return scan(text, ()).severity

    one = severity("a@x.test")
    many = severity("a@x.test b@x.test c@x.test")
    assert 0 < one < many < severity("card 4111 1111 1111 1111") == 1
    assert severity("nothing here") == 0


def test_encoded_data_is_a_known_miss():
    """Pattern matching cannot see this. The sequence rule still can, see test_behaviour."""
    assert kinds("NDExMSAxMTExIDExMTEgMTExMQ==") == {}


def test_a_large_awkward_text_is_scanned_quickly():
    import time

    start = time.perf_counter()
    for text in (
        "1 " * 100_000,
        "a" * 200_000,
        "a.b-" * 50_000,
        "salary " * 28_000,
        "+1-" * 66_000,
    ):
        scan(text, [("x", compile_template("EMP-###"))])
    assert time.perf_counter() - start < 5
