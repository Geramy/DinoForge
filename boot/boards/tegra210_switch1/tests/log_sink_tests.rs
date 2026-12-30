use boot_board_tegra210_switch1::Tegra210Board;
use boot_stage_core::board::PlatformBootBoard;
use std::sync::Mutex;

static LOG_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn capture_log(line: &str) {
    LOG_LINES.lock().unwrap().push(line.to_owned());
}

#[test]
fn stage_core_log_sink_receives_each_fragment_and_can_be_detached() {
    LOG_LINES.lock().unwrap().clear();
    let mut board = Tegra210Board::detached_default();
    board.set_log_sink(Some(capture_log));
    board.log_str("[boot] starting ");
    board.log_str("kernel read\n");
    board.set_log_sink(None);
    board.log_str("hidden\n");

    assert_eq!(
        *LOG_LINES.lock().unwrap(),
        ["[boot] starting ", "kernel read\n"]
    );
    assert_eq!(board.log_bytes(), 35);
}
