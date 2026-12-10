use std::sync::Arc;

use docklet_driver_api::protocol;
use docklet_ext_mysql::MysqlDriver;

fn main() {
    let driver = Arc::new(MysqlDriver::new());
    if let Err(err) = protocol::serve(driver, env!("CARGO_PKG_VERSION")) {
        eprintln!("docklet-driver-mysql: {err}");
        std::process::exit(1);
    }
}
