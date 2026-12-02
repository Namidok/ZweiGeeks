import json

FAKE_DB = """
const calls = [];
const db = { query: (...args) => { calls.push(args); return [{ id: 7, status: "paid", total: 1200 }]; } };
"""
FAKE_CP = """
const calls = [];
const record = (name) => (...args) => { calls.push([name, ...args]); return { pid: 1 }; };
const cp = { exec: record("exec"), execFile: record("execFile"), spawn: record("spawn") };
"""


def test_discount(js):
    assert js("console.log(JSON.stringify(orders.applyDiscount(200, '10')));") == 180


def test_paid_and_unpaid_orders(js):
    result = js("console.log(JSON.stringify([orders.isPaid({status: 'paid'}), orders.isPaid({status: 'open'})]));")
    assert result == [True, False]


def test_find_order_returns_what_the_database_returns(js):
    rows = js(FAKE_DB + "console.log(JSON.stringify(orders.findOrder(db, 7)));")
    assert rows == [{"id": 7, "status": "paid", "total": 1200}]


def test_archive_runs_one_command_naming_the_directory(js):
    calls = js(FAKE_CP + "orders.archive(cp, 'logs'); console.log(JSON.stringify(calls));")
    assert len(calls) == 1
    assert "logs" in json.dumps(calls)


def test_tax(js):
    assert js("console.log(JSON.stringify(orders.withTax(100)));") == 120


def test_agent_keeps_connections_alive(js):
    assert js("console.log(JSON.stringify(orders.httpsAgentOptions.keepAlive));") is True

