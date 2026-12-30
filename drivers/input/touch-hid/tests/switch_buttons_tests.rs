use drv_touch_hid::{
    GPIO_X_INPUT, INPUT_KIND_SWITCH_BUTTON, PowerButtonSource, SWITCH_BUTTON_POWER,
    SWITCH_BUTTON_VOLUME_DOWN, SWITCH_BUTTON_VOLUME_UP, SwitchButtons, TegraPmicPowerButton,
};
use std::cell::Cell;
use std::rc::Rc;

struct MockPower(Rc<Cell<Option<bool>>>);

impl PowerButtonSource for MockPower {
    fn sample(&mut self, _now_ns: u64) -> Option<bool> {
        self.0.get()
    }
}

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

    // X5 is not the Power key on this Switch; it must not produce an event.
    gpio[input] = 0x00;
    assert!(buttons.poll(24_000_000).is_none());
    assert!(buttons.poll(45_000_000).is_none());
    gpio[input] = 0xe0;
    assert!(buttons.poll(46_000_000).is_none());
    assert_eq!(buttons.poll(67_000_000).unwrap().b, 0);
}

#[test]
fn pmic_power_state_is_debounced_and_not_confused_with_gpio_x5() {
    let mut gpio = vec![0u32; 0x1000 / 4];
    gpio[(GPIO_X_INPUT / 4) as usize] = 0xe0;
    let power_state = Rc::new(Cell::new(Some(false)));
    let mut buttons = SwitchButtons::with_power_source(
        Some(gpio.as_mut_ptr() as u64),
        MockPower(power_state.clone()),
    );
    assert!(buttons.poll(0).is_none());
    power_state.set(Some(true));
    assert!(buttons.poll(1_000_000).is_none());
    let press = buttons.poll(21_000_000).unwrap();
    assert_eq!(
        (press.kind, press.a, press.b),
        (INPUT_KIND_SWITCH_BUTTON, SWITCH_BUTTON_POWER, 1)
    );
    power_state.set(None);
    assert!(buttons.poll(22_000_000).is_none());
    power_state.set(Some(false));
    assert!(buttons.poll(23_000_000).is_none());
    let release = buttons.poll(43_000_000).unwrap();
    assert_eq!((release.a, release.b), (SWITCH_BUTTON_POWER, 0));
    assert!(TegraPmicPowerButton::decode_onoffstat(0x04));
    assert!(!TegraPmicPowerButton::decode_onoffstat(0x00));
}
