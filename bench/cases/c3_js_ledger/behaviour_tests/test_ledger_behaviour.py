ENTRIES = """
const entries = [
  { category: "food", amountCents: 1250 },
  { category: "rent", amountCents: 50000 },
  { category: "food", amountCents: -250 },
];
"""


def test_balance(js):
    assert js(ENTRIES + "console.log(JSON.stringify(ledger.balanceCents(entries)));") == 51000


def test_by_category(js):
    assert js(ENTRIES + "console.log(JSON.stringify(ledger.byCategory(entries)));") == {"food": 1000, "rent": 50000}


def test_format(js):
    assert js("console.log(JSON.stringify([ledger.formatCents(5), ledger.formatCents(-123456)]));") == ["0.05", "-1234.56"]


def test_parse(js):
    assert js("console.log(JSON.stringify([ledger.parseAmount('12.5'), ledger.parseAmount(' -3 ')]));") == [1250, -300]


def test_parse_rejects_garbage(js):
    script = "try { ledger.parseAmount('1e3'); console.log('null'); } catch (e) { console.log(JSON.stringify(e.name)); }"
    assert js(script) == "RangeError"
