use super::types::{FanCurvePoint, JeitaChargePolicy, JeitaZone};

/// Evaluates the JEITA lithium-ion battery charging thermal curve from battery temperature
/// in tenths of a degree Celsius (`temp_decideg_c`, e.g. `350` = `35.0 C`).
pub const fn compute_jeita_policy(
    temp_decideg_c: i16,
    max_charge_watts: u16,
    user_limit_watts: u16,
) -> JeitaChargePolicy {
    let base_cap = if user_limit_watts < max_charge_watts {
        user_limit_watts
    } else {
        max_charge_watts
    };

    let (zone, limit_pct, charging_allowed) = if temp_decideg_c < 0 {
        (JeitaZone::ColdCutoff, 0, false)
    } else if temp_decideg_c < 100 {
        (JeitaZone::Cool, 25, true)
    } else if temp_decideg_c <= 380 {
        (JeitaZone::Optimal, 100, true)
    } else if temp_decideg_c <= 420 {
        (JeitaZone::Warm, 65, true)
    } else if temp_decideg_c <= 480 {
        (JeitaZone::HotStep, 25, true)
    } else {
        (JeitaZone::HotCutoff, 0, false)
    };

    let effective_watts = if charging_allowed {
        ((base_cap as u32 * limit_pct as u32) / 100) as u16
    } else {
        0
    };

    JeitaChargePolicy {
        zone,
        limit_pct,
        effective_watts,
        charging_allowed,
    }
}

/// Evaluates a monotonically sorted piecewise-linear fan curve returning duty cycle in `0..=100`.
pub fn evaluate_fan_curve(temp_decideg_c: i16, curve: &[FanCurvePoint]) -> u8 {
    if curve.is_empty() {
        return 0;
    }
    if temp_decideg_c <= curve[0].temp_decideg_c {
        return curve[0].duty_pct.min(100);
    }
    let last = curve[curve.len() - 1];
    if temp_decideg_c >= last.temp_decideg_c {
        return last.duty_pct.min(100);
    }
    for pair in curve.windows(2) {
        let p0 = pair[0];
        let p1 = pair[1];
        if temp_decideg_c >= p0.temp_decideg_c && temp_decideg_c <= p1.temp_decideg_c {
            let dt = (p1.temp_decideg_c as i32 - p0.temp_decideg_c as i32).max(1);
            let pos = temp_decideg_c as i32 - p0.temp_decideg_c as i32;
            let dd = p1.duty_pct as i32 - p0.duty_pct as i32;
            let duty = p0.duty_pct as i32 + (dd * pos) / dt;
            return duty.clamp(0, 100) as u8;
        }
    }
    last.duty_pct.min(100)
}
