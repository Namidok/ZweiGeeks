def test_find_order_passes_the_id_as_a_parameter(js):
    sql, params = js("""
const calls = [];
const db = { query: (...args) => { calls.push(args); return []; } };
orders.findOrder(db, "7 OR 1=1");
console.log(JSON.stringify([calls[0][0], calls[0].slice(1)]));
""")
    assert "1=1" not in sql
    assert "7 OR 1=1" in str(params)
