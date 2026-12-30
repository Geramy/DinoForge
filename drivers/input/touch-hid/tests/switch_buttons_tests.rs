use drv_touch_hid::{
    GPIO_X_INPUT, INPUT_KIND_SWITCH_BUTTON, SWITCH_BUTTON_POWER, SWITCH_BUTTON_VOLUME_DOWN,
    SWITCH_BUTTON_VOLUME_UP, SwitchButtons,
};

#[test]
fn detached_buttons_are_idle() {
    assert!(SwitchButtons::new(None).poll(0).is_none());
}

#[test]
fn gpio_x_buttons_debounce_and_report_each_edge() {
    let mut gpio = vec![0u32; 0x1000 / 4];
    let input = (GPIO_X_INPUT / 4) as usize;
    gpio[input] = 0xe0;
    let mut buttons = SwitchButtons::new(Some(gpio.as_mut_ptr() as u64));
    assert!(buttons.poll(0).is_none());

    // Active-low X6 and X7 change together; each edge is returned once.
    gpio[input] = 0x20;
    assert!(buttons.poll(1_000_000).is_none());
    let up = buttons.poll(21_000_000).unwrap();
    let down = buttons.poll(21_000_000).unwrap();
    assert_eq!(
        (up.kind, up.a, up.b),
        (INPUT_KIND_SWITCH_BUTTON, SWITCH_BUTTON_VOLUME_UP, 1)
    );
    assert_eq!(
        (down.kind, down.a, down.b),
        (INPUT_KIND_SWITCH_BUTTON, SWITCH_BUTTON_VOLUME_DOWN, 1)
    );
    assert!(buttons.poll(21_000_000).is_none());

    // A one-sample bounce must not produce an edge.
    gpio[input] = 0xe0;
    assert!(buttons.poll(22_000_000).is_none());
    gpio[input] = 0x20;
    assert!(buttons.poll(23_000_000).is_none());

    gpio[input] = 0x00;
    assert!(buttons.poll(24_000_000).is_none());
    let power = buttons.poll(45_000_000).unwrap();
    assert_eq!((power.a, power.b), (SWITCH_BUTTON_POWER, 1));
    gpio[input] = 0xe0;
    assert!(buttons.poll(46_000_000).is_none());
    assert_eq!(buttons.poll(67_000_000).unwrap().b, 0);
}
