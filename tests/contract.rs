use docklet_driver_api::{
    ConnectionConfig, ConnectionId, DatabaseDriver, DatabaseError, DatabaseKind,
};
use docklet_ext_mysql::MysqlDriver;
use futures_executor::block_on;

#[test]
fn kind_and_config_validation() {
    let driver = MysqlDriver::new();
    assert_eq!(driver.kind(), DatabaseKind::Mysql);
    assert!(block_on(driver.check()).is_ok());

    let wrong = ConnectionConfig::Postgres {
        host: "localhost".into(),
        port: 5432,
        database: "app".into(),
        user: "u".into(),
        ssl_mode: None,
    };
    assert!(matches!(
        block_on(driver.connect(wrong, None)),
        Err(DatabaseError::InvalidConfig { .. })
    ));

    let empty_host = ConnectionConfig::Mysql {
        host: "".into(),
        port: 3306,
        database: None,
        user: "root".into(),
        ssl_mode: None,
    };
    assert!(matches!(
        block_on(driver.connect(empty_host, None)),
        Err(DatabaseError::InvalidConfig { .. })
    ));

    assert!(matches!(
        block_on(driver.disconnect(&ConnectionId("nope".into()))),
        Err(DatabaseError::UnknownConnection { .. })
    ));
}
