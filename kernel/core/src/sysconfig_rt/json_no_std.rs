use alloc::string::String;
use alloc::vec::Vec;

fn find_json_field_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' if depth == 1 => {
                let start = i + 1;
                let mut end = start;
                let mut local_esc = false;
                while end < bytes.len() {
                    let c = bytes[end];
                    if local_esc {
                        local_esc = false;
                    } else if c == b'\\' {
                        local_esc = true;
                    } else if c == b'"' {
                        break;
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    return None;
                }
                let candidate_key = &json[start..end];
                let mut after = end + 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if after < bytes.len() && bytes[after] == b':' {
                    if candidate_key == key {
                        let mut val_start = after + 1;
                        while val_start < bytes.len() && bytes[val_start].is_ascii_whitespace() {
                            val_start += 1;
                        }
                        return Some(&json[val_start..]);
                    }
                    i = after + 1;
                    continue;
                }
                i = end + 1;
            }
            b'"' => {
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

pub(super) fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let val = find_json_field_value_start(json, key)?;
    let bytes = val.as_bytes();
    if bytes.first().copied()? != b'"' {
        return None;
    }
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some(out);
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0c'),
                b'u' if i + 4 < bytes.len() => {
                    let hex_str = core::str::from_utf8(&bytes[i + 1..i + 5]).ok()?;
                    let code = u32::from_str_radix(hex_str, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 4;
                }
                _ => return None,
            }
            i += 1;
            continue;
        }
        let ch = val[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

pub(super) fn extract_json_u64_field(json: &str, key: &str) -> Option<u64> {
    let val = find_json_field_value_start(json, key)?;
    let mut end = 0usize;
    let bytes = val.as_bytes();
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == 0 {
        return None;
    }
    val[..end].parse::<u64>().ok()
}

pub(super) fn decode_base64_no_std(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let pad = usize::from(chunk[2] == b'=') + usize::from(chunk[3] == b'=');
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' { 0 } else { val(chunk[2])? };
        let d = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if pad == 0 {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}
