//! Pure parsers for kernel text files and sysctl byte buffers.
//!
//! Nothing here touches the host, so every parser is tested on any OS with synthetic input.
//! The platform collectors read the evidence and hand it to these functions.
// See #1
// Each OS collector uses only its own half of these parsers; all are tested on every OS.
#![cfg_attr(not(test), allow(dead_code))]

/// Memory and swap totals from `/proc/meminfo`, in bytes; an absent or malformed key is `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemInfo {
    pub total: Option<u64>,
    pub available: Option<u64>,
    pub swap_total: Option<u64>,
    pub swap_free: Option<u64>,
}

/// Parses `/proc/meminfo` text (values in kB) into byte counts.
pub fn parse_meminfo(text: &str) -> MemInfo {
    let mut info = MemInfo::default();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let slot = match key.trim() {
            "MemTotal" => &mut info.total,
            "MemAvailable" => &mut info.available,
            "SwapTotal" => &mut info.swap_total,
            "SwapFree" => &mut info.swap_free,
            _ => continue,
        };
        *slot = parse_kib(rest);
    }
    info
}

/// Parses `"<n> kB"` into bytes; a bare number is taken as bytes.
fn parse_kib(rest: &str) -> Option<u64> {
    let mut parts = rest.split_whitespace();
    let n: u64 = parts.next()?.parse().ok()?;
    match (parts.next(), parts.next()) {
        (Some("kB"), None) => n.checked_mul(1024),
        (None, None) => Some(n),
        _ => None,
    }
}

/// Parses a finite, non-negative float; rejects `nan`, `inf` and negatives.
fn parse_finite(s: &str) -> Option<f64> {
    let v: f64 = s.parse().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

/// Parses the 1, 5 and 15 minute load averages from `/proc/loadavg`.
pub fn parse_loadavg(text: &str) -> Option<[f64; 3]> {
    let mut fields = text.split_whitespace();
    let one = parse_finite(fields.next()?)?;
    let five = parse_finite(fields.next()?)?;
    let fifteen = parse_finite(fields.next()?)?;
    Some([one, five, fifteen])
}

/// Parses the `some avg10` percentage from a `/proc/pressure/*` file.
pub fn parse_psi_some_avg10(text: &str) -> Option<f64> {
    let line = text
        .lines()
        .find(|l| l.split_whitespace().next() == Some("some"))?;
    let field = line
        .split_whitespace()
        .find_map(|f| f.strip_prefix("avg10="))?;
    parse_finite(field)
}

/// Returns `PRETTY_NAME` from os-release text, falling back to `VERSION_ID`.
pub fn parse_os_release(text: &str) -> Option<String> {
    let mut pretty = None;
    let mut version_id = None;
    for line in text.lines() {
        let Some((key, raw)) = line.trim().split_once('=') else {
            continue;
        };
        let value = unquote(raw.trim());
        if value.is_empty() {
            continue;
        }
        match key {
            "PRETTY_NAME" => pretty = Some(value),
            "VERSION_ID" => version_id = Some(value),
            _ => {}
        }
    }
    pretty.or(version_id)
}

/// Strips one pair of matching shell quotes and resolves backslash escapes inside them.
fn unquote(raw: &str) -> String {
    let quoted = raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')));
    if !quoted {
        return raw.to_string();
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parses whole seconds of uptime from the first field of `/proc/uptime`.
pub fn parse_uptime(text: &str) -> Option<u64> {
    let secs = parse_finite(text.split_whitespace().next()?)?;
    // Truncation to whole seconds is intended; the value is finite and non-negative.
    Some(secs as u64)
}

/// Swap figures decoded from a macOS `xsw_usage` buffer, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapUsage {
    pub total: u64,
    pub used: u64,
}

/// Decodes the `vm.swapusage` sysctl buffer: native-endian u64 total, avail, used at 0, 8, 16.
pub fn decode_xsw_usage(bytes: &[u8]) -> Option<SwapUsage> {
    let total = read_u64(bytes, 0)?;
    let used = read_u64(bytes, 16)?;
    (used <= total).then_some(SwapUsage { total, used })
}

/// Decodes a 4- or 8-byte native-endian unsigned sysctl integer.
pub fn decode_uint(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        4 => Some(u64::from(u32::from_ne_bytes(bytes.try_into().ok()?))),
        8 => read_u64(bytes, 0),
        _ => None,
    }
}

/// Decodes a NUL-terminated UTF-8 sysctl string; empty is `None`.
pub fn decode_c_string(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = std::str::from_utf8(&bytes[..end]).ok()?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// Decodes `tv_sec` from a 64-bit `struct timeval` buffer such as `kern.boottime`.
pub fn decode_timeval_secs(bytes: &[u8]) -> Option<i64> {
    if bytes.len() < 16 {
        return None;
    }
    Some(i64::from_ne_bytes(bytes[..8].try_into().ok()?))
}

/// Reads a native-endian u64 at `offset`, or `None` if the buffer is too short.
fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_ne_bytes(slice.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_meminfo_reads_keys_in_bytes() {
        let full = "MemTotal:       16384 kB\nMemFree:  100 kB\nMemAvailable:    8192 kB\n\
                    SwapTotal:  2048 kB\nSwapFree:   1024 kB\n";
        let cases = [
            (
                full,
                MemInfo {
                    total: Some(16_777_216),
                    available: Some(8_388_608),
                    swap_total: Some(2_097_152),
                    swap_free: Some(1_048_576),
                },
            ),
            ("", MemInfo::default()),
            (
                "MemTotal: abc kB\nMemAvailable: 4 MB\nSwapTotal: 0 kB\n",
                MemInfo {
                    swap_total: Some(0),
                    ..MemInfo::default()
                },
            ),
        ];
        for (input, want) in cases {
            assert_eq!(parse_meminfo(input), want, "input={input:?}");
        }
    }

    #[test]
    fn parse_loadavg_reads_three_fields() {
        let cases = [
            ("0.52 1.25 2.00 3/456 7890\n", Some([0.52, 1.25, 2.0])),
            ("0.00 0.00 0.00 1/1 1", Some([0.0, 0.0, 0.0])),
            ("0.5 1.0", None),
            ("x 1 2", None),
            ("nan 1 2", None),
            ("", None),
        ];
        for (input, want) in cases {
            assert_eq!(parse_loadavg(input), want, "input={input:?}");
        }
    }

    #[test]
    fn parse_psi_reads_some_avg10() {
        let cases = [
            (
                "some avg10=1.50 avg60=0.75 avg300=0.10 total=12345\n\
                 full avg10=0.25 avg60=0.00 avg300=0.00 total=99\n",
                Some(1.5),
            ),
            (
                "full avg10=9.00 avg60=0 avg300=0 total=1\nsome avg10=0.00 avg60=0 total=0\n",
                Some(0.0),
            ),
            ("full avg10=9.00 avg60=0 avg300=0 total=1\n", None),
            ("some avg60=1.00 total=1\n", None),
            ("", None),
        ];
        for (input, want) in cases {
            assert_eq!(parse_psi_some_avg10(input), want, "input={input:?}");
        }
    }

    #[test]
    fn parse_os_release_prefers_pretty_name() {
        let cases = [
            (
                "NAME=\"Example OS\"\nVERSION_ID=\"1.2\"\nPRETTY_NAME=\"Example OS 1.2 LTS\"\n",
                Some("Example OS 1.2 LTS"),
            ),
            ("ID=example\nVERSION_ID=7\n", Some("7")),
            ("PRETTY_NAME='Single Quoted'\n", Some("Single Quoted")),
            (
                "PRETTY_NAME=\"Has \\\"escape\\\"\"\n",
                Some("Has \"escape\""),
            ),
            ("PRETTY_NAME=\"\"\nVERSION_ID=3\n", Some("3")),
            ("# comment only\n", None),
        ];
        for (input, want) in cases {
            assert_eq!(parse_os_release(input).as_deref(), want, "input={input:?}");
        }
    }

    #[test]
    fn parse_uptime_truncates_to_seconds() {
        let cases = [
            ("12345.67 54321.00\n", Some(12_345)),
            ("0.99 0.10", Some(0)),
            ("-1 0", None),
            ("", None),
        ];
        for (input, want) in cases {
            assert_eq!(parse_uptime(input), want, "input={input:?}");
        }
    }

    fn xsw(total: u64, avail: u64, used: u64) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&total.to_ne_bytes());
        buf.extend_from_slice(&avail.to_ne_bytes());
        buf.extend_from_slice(&used.to_ne_bytes());
        buf.extend_from_slice(&16_384u32.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf
    }

    #[test]
    fn decode_xsw_usage_reads_total_and_used() {
        let cases = [
            (
                xsw(4_294_967_296, 1_073_741_824, 3_221_225_472),
                Some(SwapUsage {
                    total: 4_294_967_296,
                    used: 3_221_225_472,
                }),
            ),
            (xsw(0, 0, 0), Some(SwapUsage { total: 0, used: 0 })),
            (xsw(10, 0, 20), None),
            (vec![0u8; 16], None),
        ];
        for (input, want) in cases {
            assert_eq!(decode_xsw_usage(&input), want, "len={}", input.len());
        }
    }

    #[test]
    fn decode_sysctl_scalars() {
        assert_eq!(decode_uint(&4u32.to_ne_bytes()), Some(4));
        assert_eq!(
            decode_uint(&17_179_869_184u64.to_ne_bytes()),
            Some(17_179_869_184)
        );
        assert_eq!(decode_uint(&[1, 2]), None);
        assert_eq!(decode_c_string(b"15.1\0"), Some("15.1".to_string()));
        assert_eq!(decode_c_string(b"\0"), None);
        let mut tv = 1_700_000_000i64.to_ne_bytes().to_vec();
        tv.extend_from_slice(&[0u8; 8]);
        assert_eq!(decode_timeval_secs(&tv), Some(1_700_000_000));
        assert_eq!(decode_timeval_secs(&[0u8; 8]), None);
    }
}
