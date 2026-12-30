use boot_board_tegra210_switch1::panic_report;

#[test]
fn formatted_panic_message_and_location_reach_the_console() {
    let mut output = String::new();
    panic_report::emit_panic(
        format_args!("index out of bounds: len is {}, index is {}", 4, 8),
        Some(("src/storage.rs", 127)),
        |fragment| output.push_str(fragment),
    );
    assert_eq!(
        output,
        "[DINOBOOT-STAGE1] PANIC: index out of bounds: len is 4, index is 8 @ src/storage.rs:127\n"
    );
}
