use docklet_driver_api::Value;
use docklet_ext_mysql::{
    column_type_name, convert_value, is_binary_column, is_implicit_commit, is_read_sql,
    quote_ident, split_mysql_foreign_keys, transaction_control,
};
use mysql::consts::ColumnType;
use mysql::Value as MyValue;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn range(&mut self, n: usize) -> usize { (self.next_u64() as usize) % n }
    fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T { &s[self.range(s.len())] }
}

#[test]
fn prop_mysql_classifier_blocks_exec_comments_and_smuggling() {
    let mut rng = Rng(0x3750_0001);
    let prefixes = ["", "\u{FEFF}", "-- c\n", "# hash\n", "/* note */ "];
    let dmls = ["DROP TABLE t", "DELETE FROM t", "INSERT INTO t VALUES (1)", "UPDATE t SET a = 1"];
    for _ in 0..150 {
        let p = *rng.pick(&prefixes);
        let dml = *rng.pick(&dmls);
        assert!(!is_read_sql(&format!("{p}/*!50000 {dml} */ SELECT 1")));
        assert!(!is_read_sql(&format!("{p}SELECT 1; {dml}")));
        assert!(!is_read_sql(&format!("{p}WITH x AS ({dml}) SELECT * FROM x")));
        assert!(!is_read_sql(&format!("{p}EXPLAIN ANALYZE SELECT 1")));
        assert!(!is_read_sql(&format!("{p}SELECT * INTO OUTFILE '/tmp/x' FROM t")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM t FOR UPDATE")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM t FOR SHARE")));
        assert!(is_read_sql(&format!("{p}SELECT '{dml}; /*!50000 x */' FROM t")));
        assert!(is_read_sql(&format!("{p}SHOW TABLES")));
        assert!(is_read_sql(&format!("{p}DESCRIBE users")));
        assert_eq!(transaction_control(&format!("{p}ROLLBACK\tTO\tsp1")), None);
        assert_eq!(transaction_control(&format!("{p}COMMIT; {dml}")), None);
        assert_eq!(transaction_control(&format!("{p}COMMIT WORK;")), Some("commit"));
        assert!(is_implicit_commit(&format!("{p}ALTER TABLE t ADD c INT")));
        assert!(is_implicit_commit(&format!("{p}CREATE TABLE t (a INT)")));
        assert!(!is_implicit_commit(&format!("{p}INSERT INTO t VALUES (1)")));
    }
}

#[test]
fn prop_mysql_charset63_binary_classification_and_type_names() {
    let bin_text_pairs = [
        (ColumnType::MYSQL_TYPE_VAR_STRING, "VARBINARY", "VARCHAR"),
        (ColumnType::MYSQL_TYPE_VARCHAR, "VARBINARY", "VARCHAR"),
        (ColumnType::MYSQL_TYPE_STRING, "BINARY", "CHAR"),
        (ColumnType::MYSQL_TYPE_TINY_BLOB, "TINYBLOB", "TINYTEXT"),
        (ColumnType::MYSQL_TYPE_MEDIUM_BLOB, "MEDIUMBLOB", "MEDIUMTEXT"),
        (ColumnType::MYSQL_TYPE_LONG_BLOB, "LONGBLOB", "LONGTEXT"),
        (ColumnType::MYSQL_TYPE_BLOB, "BLOB", "TEXT"),
    ];
    for (ct, bin_name, txt_name) in bin_text_pairs {
        assert!(is_binary_column(ct, 63), "{ct:?} charset 63 must be binary");
        assert_eq!(column_type_name(ct, 63), bin_name);
        // utf8mb4_general_ci (45), utf8mb4_bin (46), utf8_general_ci (33), utf8mb4_0900_ai_ci (255)
        for cs in [8u16, 33, 45, 46, 255] {
            assert!(!is_binary_column(ct, cs), "{ct:?} charset {cs} must NOT be binary");
            assert_eq!(column_type_name(ct, cs), txt_name);
        }
    }
    assert!(is_binary_column(ColumnType::MYSQL_TYPE_BIT, 63));
    assert!(is_binary_column(ColumnType::MYSQL_TYPE_GEOMETRY, 63));
}

#[test]
fn prop_mysql_convert_value_roundtrip_and_non_finite_safety() {
    let mut rng = Rng(0x3750_0002);
    for _ in 0..200 {
        // Signed i64 integers round-trip to Value::Int
        let n = rng.next_u64() as i64;
        assert_eq!(convert_value(MyValue::Bytes(n.to_string().into_bytes()), ColumnType::MYSQL_TYPE_LONGLONG, false), Value::Int(n));
        // Unsigned u64 > i64::MAX stays lossless Value::Text
        let big = (i64::MAX as u64) + 1 + (rng.next_u64() % 1_000_000);
        assert_eq!(convert_value(MyValue::Bytes(big.to_string().into_bytes()), ColumnType::MYSQL_TYPE_LONGLONG, false), Value::Text(big.to_string()));
        // Arbitrary binary bytes are preserved bit-for-bit
        let len = rng.range(64);
        let raw: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        assert_eq!(convert_value(MyValue::Bytes(raw.clone()), ColumnType::MYSQL_TYPE_VAR_STRING, true), Value::Bytes(raw.clone()));
        // Invalid UTF-8 in text column never panics and yields valid Rust UTF-8 Text
        let txt_val = convert_value(MyValue::Bytes(raw), ColumnType::MYSQL_TYPE_VAR_STRING, false);
        assert!(matches!(txt_val, Value::Text(_)));
    }
    // Non-finite floats become JSON-safe Text (never Value::Float(NaN/Inf))
    for s in ["NaN", "inf", "-inf", "Infinity", "-Infinity"] {
        let v = convert_value(MyValue::Bytes(s.as_bytes().to_vec()), ColumnType::MYSQL_TYPE_DOUBLE, false);
        assert_eq!(v, Value::Text(s.into()));
    }
    assert_eq!(convert_value(MyValue::NULL, ColumnType::MYSQL_TYPE_LONG, false), Value::Null);
}

#[test]
fn prop_mysql_quote_ident_and_split_foreign_keys() {
    let mut rng = Rng(0x3750_0003);
    for _ in 0..100 {
        let raw: String = (0..1 + rng.range(16)).map(|_| *rng.pick(&['a', 'b', '`', ' ', '1', '_'])).collect();
        let q = quote_ident(&raw);
        assert!(q.starts_with('`') && q.ends_with('`'));
        let inner = &q[1..q.len() - 1];
        assert_eq!(inner.replace("``", "`"), raw);
    }

    for fk_count in 0..=4 {
        let mut lines = vec![
            "CREATE TABLE `orders` (".to_owned(),
            "  `id` bigint NOT NULL,".to_owned(),
            "  PRIMARY KEY (`id`),".to_owned(),
        ];
        for i in 0..fk_count {
            let comma = if i + 1 < fk_count { "," } else { "" };
            lines.push(format!("  CONSTRAINT `fk_{i}` FOREIGN KEY (`u_{i}`) REFERENCES `users` (`id`){comma}"));
        }
        if fk_count == 0 {
            lines[2] = "  PRIMARY KEY (`id`)".to_owned();
        }
        lines.push(") ENGINE=InnoDB".to_owned());
        let ddl_in = lines.join("\n");
        let exp = split_mysql_foreign_keys("app", "orders", &ddl_in);
        assert!(!exp.ddl.contains("FOREIGN KEY"), "FK leaked into table DDL: {}", exp.ddl);
        assert!(!exp.ddl.contains(",\n)"), "dangling comma before closing paren: {}", exp.ddl);
        assert!(exp.ddl.ends_with(';'));
        let fk_lines: Vec<&str> = exp.foreign_keys.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(fk_lines.len(), fk_count);
    }
}
