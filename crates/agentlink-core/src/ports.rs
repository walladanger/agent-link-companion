//! Windows excluded-port check.
//!
//! The parser is pure and tested on every OS. The hub queries `netsh` only
//! on Windows. `AGENTLINK_EXCLUDED_PORTS` (for example `18765-18770,80`)
//! adds ranges on every OS so the refusal can be tested without `netsh`.

use std::env;

use crate::error::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

pub struct ExclusionQuery {
    pub ranges: Vec<PortRange>,
    pub warning: Option<String>,
}

pub fn exclusion_message(port: u16, range: PortRange) -> String {
    format!(
        "port {port} is inside Windows excluded port range {}-{}",
        range.start, range.end
    )
}

pub fn find_exclusion(port: u16, ranges: &[PortRange]) -> Option<PortRange> {
    ranges
        .iter()
        .copied()
        .find(|range| port >= range.start && port <= range.end)
}

pub fn check_port(port: u16, ranges: &[PortRange]) -> Result<(), Error> {
    if let Some(range) = find_exclusion(port, ranges) {
        Err(Error::PortExcluded(exclusion_message(port, range)))
    } else {
        Ok(())
    }
}

pub fn excluded_ranges() -> ExclusionQuery {
    let mut ranges = Vec::new();
    if let Ok(text) = env::var("AGENTLINK_EXCLUDED_PORTS") {
        ranges.extend(parse_range_list(&text));
    }
    #[cfg(windows)]
    let warning = match query_netsh() {
        Ok(more) => {
            ranges.extend(more);
            None
        }
        Err(err) => Some(err),
    };
    #[cfg(not(windows))]
    let warning = None;
    ExclusionQuery { ranges, warning }
}

pub fn parse_range_list(text: &str) -> Vec<PortRange> {
    text.split(',')
        .filter_map(|part| {
            let part = part.trim();
            if part.is_empty() {
                return None;
            }
            let mut bits = part.split('-');
            let start: u16 = bits.next()?.trim().parse().ok()?;
            let end = match bits.next() {
                Some(value) => value.trim().parse().ok()?,
                None => start,
            };
            (start <= end).then_some(PortRange { start, end })
        })
        .collect()
}

/// Parse `netsh interface ipv4 show excludedportrange protocol=tcp`.
pub fn parse_netsh_excluded(output: &str) -> Vec<PortRange> {
    let mut ranges = Vec::new();
    for line in output.lines() {
        let numbers: Vec<u16> = line
            .split_whitespace()
            .filter_map(|token| token.parse().ok())
            .collect();
        if numbers.len() == 2 && numbers[0] <= numbers[1] {
            ranges.push(PortRange {
                start: numbers[0],
                end: numbers[1],
            });
        }
    }
    ranges
}

#[cfg(windows)]
fn query_netsh() -> Result<Vec<PortRange>, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "show",
            "excludedportrange",
            "protocol=tcp",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|err| format!("could not run netsh: {err}"))?;
    if !output.status.success() {
        return Err(format!("netsh exited with {}", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_netsh_excluded(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netsh_sample_and_refusal_message() {
        let sample = "\
Protocol tcp Port Exclusion Ranges

Start Port    End Port
----------    --------
      2869        2869
     50000       50059     *

* - Administered port exclusions.
";
        let ranges = parse_netsh_excluded(sample);
        assert_eq!(
            ranges,
            vec![
                PortRange {
                    start: 2869,
                    end: 2869
                },
                PortRange {
                    start: 50000,
                    end: 50059
                }
            ]
        );
        let err = check_port(50010, &ranges).unwrap_err();
        assert_eq!(
            err.to_string(),
            "port 50010 is inside Windows excluded port range 50000-50059"
        );
        assert!(check_port(18765, &ranges).is_ok());
    }

    #[test]
    fn range_list_accepts_single_ports() {
        let ranges = parse_range_list("18765-18770, 80");
        assert_eq!(ranges.len(), 2);
        assert!(find_exclusion(80, &ranges).is_some());
        assert!(find_exclusion(18770, &ranges).is_some());
        assert!(find_exclusion(18771, &ranges).is_none());
    }
}
