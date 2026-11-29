// Decoding of raw registry value data. Kept free of Windows API types so the
// rules can be unit tested on any host.

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;
pub const REG_QWORD: u32 = 11;

#[derive(Debug, PartialEq)]
pub enum DecodedValue {
    String(String),
    Integer(i64),
    Other,
}

// Mirrors what Microsoft.Win32.RegistryKey.GetValue returned to the previous
// PowerShell implementation: REG_SZ and REG_EXPAND_SZ (read without expansion)
// become strings, REG_DWORD becomes a signed 32-bit integer, REG_QWORD a
// signed 64-bit integer, and every other type is something that is neither.
pub fn decode_value(value_type: u32, data: &[u8]) -> Result<DecodedValue, String> {
    match value_type {
        REG_SZ | REG_EXPAND_SZ => decode_string(data).map(DecodedValue::String),
        REG_DWORD => Ok(match data.first_chunk::<4>() {
            Some(bytes) => DecodedValue::Integer(i64::from(i32::from_le_bytes(*bytes))),
            None => DecodedValue::Other,
        }),
        REG_QWORD => Ok(match data.first_chunk::<8>() {
            Some(bytes) => DecodedValue::Integer(i64::from_le_bytes(*bytes)),
            None => DecodedValue::Other,
        }),
        _ => Ok(DecodedValue::Other),
    }
}

// Registry strings are not guaranteed to be NUL terminated, and may carry
// trailing NULs. Stop at the first NUL like the Win32 string APIs do. Invalid
// UTF-16 is rejected instead of being replaced, so a path is never silently
// rewritten into a different one.
fn decode_string(data: &[u8]) -> Result<String, String> {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .collect();
    let end = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
    String::from_utf16(&units[..end]).map_err(|_| "the value is not valid UTF-16".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str, terminators: usize) -> Vec<u8> {
        text.encode_utf16()
            .chain(std::iter::repeat_n(0, terminators))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn strings_stop_at_the_first_nul() {
        assert_eq!(
            decode_value(REG_SZ, &utf16("D:\\数据\\sing-box", 1)),
            Ok(DecodedValue::String("D:\\数据\\sing-box".to_owned()))
        );
        assert_eq!(
            decode_value(REG_SZ, &utf16("C:\\a", 0)),
            Ok(DecodedValue::String("C:\\a".to_owned()))
        );
        assert_eq!(
            decode_value(REG_SZ, &utf16("C:\\a", 3)),
            Ok(DecodedValue::String("C:\\a".to_owned()))
        );
        let mut embedded = utf16("C:\\a", 1);
        embedded.extend(utf16("junk", 1));
        assert_eq!(
            decode_value(REG_SZ, &embedded),
            Ok(DecodedValue::String("C:\\a".to_owned()))
        );
        assert_eq!(decode_value(REG_SZ, &[]), Ok(DecodedValue::String(String::new())));
        // An odd trailing byte cannot form a UTF-16 unit and is ignored.
        let mut odd = utf16("C:\\a", 0);
        odd.push(0x41);
        assert_eq!(
            decode_value(REG_SZ, &odd),
            Ok(DecodedValue::String("C:\\a".to_owned()))
        );
    }

    #[test]
    fn expandable_strings_are_not_expanded() {
        assert_eq!(
            decode_value(REG_EXPAND_SZ, &utf16("%LOCALAPPDATA%\\sing-box", 1)),
            Ok(DecodedValue::String("%LOCALAPPDATA%\\sing-box".to_owned()))
        );
    }

    #[test]
    fn invalid_utf16_is_rejected() {
        let lone_surrogate = 0xD800u16.to_le_bytes();
        assert!(decode_value(REG_SZ, &lone_surrogate).is_err());
    }

    #[test]
    fn integers_follow_dotnet_signedness() {
        assert_eq!(decode_value(REG_DWORD, &2u32.to_le_bytes()), Ok(DecodedValue::Integer(2)));
        assert_eq!(
            decode_value(REG_DWORD, &u32::MAX.to_le_bytes()),
            Ok(DecodedValue::Integer(-1))
        );
        assert_eq!(decode_value(REG_QWORD, &2u64.to_le_bytes()), Ok(DecodedValue::Integer(2)));
        assert_eq!(decode_value(REG_DWORD, &[2, 0]), Ok(DecodedValue::Other));
        assert_eq!(decode_value(REG_QWORD, &[2, 0, 0, 0]), Ok(DecodedValue::Other));
    }

    #[test]
    fn other_types_are_neither_strings_nor_integers() {
        const REG_NONE: u32 = 0;
        const REG_BINARY: u32 = 3;
        const REG_DWORD_BIG_ENDIAN: u32 = 5;
        const REG_MULTI_SZ: u32 = 7;
        for value_type in [REG_NONE, REG_BINARY, REG_DWORD_BIG_ENDIAN, REG_MULTI_SZ] {
            assert_eq!(decode_value(value_type, &utf16("2", 2)), Ok(DecodedValue::Other));
        }
    }
}
